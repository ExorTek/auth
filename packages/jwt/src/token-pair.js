/**
 * Access + refresh token pair with **reuse detection** — the killer
 * feature of this package. Refresh rotation follows RFC 6749 §10.4:
 * if the same refresh token is submitted twice outside the network-race
 * grace window, the entire family (all refresh tokens tied to that
 * user session) is revoked and `REFRESH_REUSED` raised.
 *
 * Subpath entry point (`@exortek/jwt/token-pair`).
 */

import { createCipheriv, createDecipheriv, createPublicKey, hkdfSync, randomBytes } from 'node:crypto';

import { resolveHashFn, resolveEncoding, randomBuffer } from '@exortek/shared/resolve';
import { isFunction, isInteger, isNumber, isString } from '@exortek/shared/predicates';

import { JwtError, ErrorCode } from './internal/errors.js';
import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { parseDurationSeconds } from './internal/duration.js';
import { createKeyMutex } from './internal/mutex.js';
import { normalizeKey } from './internal/keys.js';
import { sign } from './sign.js';
import { verify } from './verify.js';

// Fallback for stores without atomic markUsed — serialises the
// get→check→add sequence in-process so two concurrent rotate calls
// for the same key don't both observe usedAt:null.
const _rotateLock = createKeyMutex();

// The grace window re-accepts a spent refresh token, so it stays a network-race
// allowance, not a replay window.
const MAX_REUSE_WINDOW_SEC = 60;

const REFRESH_TYP = 'refresh+jwt';

// 128 bits: below this an opaque refresh token is guessable.
const MIN_REFRESH_TOKEN_BYTES = 16;

/**
 * @typedef {import('./internal/keys.js').KeyInput} KeyInput
 * @typedef {import('./internal/memory-store.js').Store} Store
 * @typedef {import('./sign.js').SignOptions} SignOptions
 *
 * @typedef {Object} RefreshOptions
 * @property {string} [alg]                                              Alg for signed refresh (opaque:false). Ignored — and no longer required — on the opaque default path.
 * @property {string | number} expiresIn                                 REQUIRED.
 * @property {boolean} [opaque]                                          Default true — random string. false → signed JWT refresh.
 * @property {number} [tokenSize]                                        Default 32 bytes, minimum 16.
 * @property {string} [encoding]                                         'base64url' | 'base64' | 'hex' | 'crockford' | 'uuid'.
 * @property {string} [hashAlgo]                                         Built-in: 'sha256' | 'sha384' | 'sha512'.
 * @property {(pt: string) => string | Promise<string>} [hashFn]         Custom override — wins over hashAlgo.
 * @property {() => Promise<{ plaintext: string, storeKey: string }>} [generate]  Custom generator — wins over hashFn.
 * @property {Store} store                                               REQUIRED.
 *
 * @typedef {Object} SecretPair
 * @property {KeyInput} access
 * @property {KeyInput} refresh
 *
 * @typedef {Object} CreateOptions
 * @property {SecretPair} secret
 * @property {SignOptions} access
 * @property {RefreshOptions} refresh
 * @property {string} [familyId]
 *
 * @typedef {Object} CreateResult
 * @property {string} accessToken
 * @property {string} refreshToken
 * @property {Date} accessExpiresAt
 * @property {Date} refreshExpiresAt
 * @property {string} familyId
 *
 * @typedef {Object} RotateOptions
 * @property {SecretPair} secret
 * @property {SignOptions} access
 * @property {RefreshOptions} refresh
 * @property {boolean} [detectReuse]                                     Default true.
 * @property {number | string} [reuseWindow]                             grace for network races; seconds for a bare number, or a duration string such as "5s". Default 0, at most 60.
 * @property {Record<string, unknown>} [payload]                         Override stored payload for the new access token.
 *
 * @typedef {Object} RevokeOptions
 * @property {Store} store
 * @property {string} [hashAlgo]
 * @property {(pt: string) => string | Promise<string>} [hashFn]
 */

/**
 * @param {Record<string, unknown>} payload
 * @param {CreateOptions} options
 * @returns {Promise<CreateResult>}
 */
export async function create(payload, options) {
  await _assertCreateOptions(options);
  const { secret, access, refresh } = options;
  const familyId = options.familyId || randomBytes(8).toString('hex');

  const now = Math.floor(Date.now() / 1000);
  const refreshTtl = parseDurationSeconds(refresh.expiresIn);
  const refreshExpiresAtSec = now + Math.floor(refreshTtl);

  const signed = await sign(payload, secret.access, { ...access, returnMetadata: true });
  const { plaintext: refreshPlaintext, storeKey: refreshStoreKey } = await _generateRefresh(
    refresh,
    payload,
    secret.refresh,
    refreshExpiresAtSec,
  );

  await refresh.store.add(refreshStoreKey, refreshExpiresAtSec, {
    familyId,
    payload,
    usedAt: null,
  });

  return {
    accessToken: signed.token,
    refreshToken: refreshPlaintext,
    accessExpiresAt: /** @type {Date} */ (signed.expiresAt),
    refreshExpiresAt: new Date(refreshExpiresAtSec * 1000),
    familyId,
  };
}

/**
 * Rotate a refresh token — issues a new access + refresh pair and
 * marks the old refresh as consumed. Second use of the same refresh
 * (outside the network-race grace window) triggers reuse detection:
 * the entire family (every refresh with the same `familyId`) is
 * revoked and `REFRESH_REUSED` raised.
 *
 * Concurrent rotations of the *same* refresh token are serialised.
 * Built-in stores (memory + redis) expose an atomic `markUsed()`
 * that stamps `usedAt` via compare-and-swap (Lua script on Redis),
 * making this safe across processes. Custom stores without `markUsed`
 * fall back to the in-process per-key mutex.
 *
 * @param {string} oldRefreshToken
 * @param {RotateOptions} options
 * @returns {Promise<CreateResult>}
 */
export async function rotate(oldRefreshToken, options) {
  await _assertCreateOptions(options);
  assertNonEmptyString(oldRefreshToken, 'rotate.refreshToken');
  const { refresh } = options;
  const detectReuse = options.detectReuse !== false;
  const graceSec = options.reuseWindow !== undefined ? parseDurationSeconds(options.reuseWindow) : 0;
  if (graceSec > MAX_REUSE_WINDOW_SEC) {
    throw invalidArgument(
      `rotate.options.reuseWindow must be at most ${MAX_REUSE_WINDOW_SEC} seconds; got ${graceSec}`,
    );
  }

  const hashFn = resolveHashFn(refresh, invalidArgument);
  const storeKey = await hashFn(oldRefreshToken);

  const hasAtomicMarkUsed = isFunction(refresh.store.markUsed);

  const doRotate = async () => {
    const nowSec = Math.floor(Date.now() / 1000);
    let record;
    let isReplay;

    if (hasAtomicMarkUsed) {
      const cas = await refresh.store.markUsed(storeKey, nowSec);
      if (!cas) {
        throw new JwtError(
          ErrorCode.REVOKED,
          'rotate: refresh token is unknown or already revoked (family may have been invalidated)',
        );
      }
      record = cas.record;
      isReplay = !cas.swapped;
    } else {
      record = await refresh.store.get(storeKey);
      if (!record) {
        throw new JwtError(
          ErrorCode.REVOKED,
          'rotate: refresh token is unknown or already revoked (family may have been invalidated)',
        );
      }
      const meta = record.metadata || {};
      isReplay = isNumber(meta.usedAt);
      if (!isReplay) {
        await refresh.store.add(storeKey, record.expiresAt, { ...meta, usedAt: nowSec });
      }
    }

    const meta = record.metadata || {};

    if (isReplay) {
      const ageSec = nowSec - meta.usedAt;
      const outsideGrace = graceSec === 0 ? true : ageSec > graceSec;
      if (detectReuse && outsideGrace) {
        if (isString(meta.familyId)) {
          // Tombstone first, so a concurrent rotation that is still minting
          // its child token sees the revoked family and discards it.
          await refresh.store.add(_tombstoneKey(meta.familyId), _tombstoneExpiry(refresh), { revoked: true });
          await refresh.store.deleteAll({ familyId: meta.familyId });
        } else {
          await refresh.store.delete(storeKey);
        }
        throw new JwtError(
          ErrorCode.REFRESH_REUSED,
          `rotate: refresh token reuse detected (used ${ageSec}s ago, outside ${graceSec}s grace) — family revoked (RFC 6749 §10.4)`,
        );
      }
      if (detectReuse) {
        return _graceReplay(oldRefreshToken, record, meta, options);
      }
    }

    const payload = /** @type {Record<string, unknown>} */ (options.payload || meta.payload || {});
    const familyId = isString(meta.familyId) ? meta.familyId : undefined;

    if (familyId && (await refresh.store.has(_tombstoneKey(familyId)))) {
      throw _reused();
    }
    const pair = await create(payload, { ...options, familyId });
    if (familyId && (await refresh.store.has(_tombstoneKey(familyId)))) {
      await refresh.store.deleteAll({ familyId });
      throw _reused();
    }
    if (graceSec > 0) {
      // Keep the successor (sealed to the parent token) so a replay inside the
      // grace window gets this same pair back, not a second lineage.
      await refresh.store.add(storeKey, record.expiresAt, {
        ...meta,
        usedAt: isNumber(meta.usedAt) ? meta.usedAt : nowSec,
        successor: _sealSuccessor(oldRefreshToken, pair.refreshToken, pair.refreshExpiresAt),
      });
    }
    return pair;
  };

  // Stores with atomic markUsed don't need the in-process mutex — the
  // CAS itself serialises. Legacy/custom stores still rely on it.
  if (hasAtomicMarkUsed) {
    return doRotate();
  }
  return _rotateLock.withLock(storeKey, doRotate);
}

/**
 * Answer a replay inside the grace window: the recorded successor refresh token
 * plus a fresh access token. No new refresh record is minted.
 *
 * @param {string} oldRefreshToken
 * @param {{ expiresAt: number }} record
 * @param {Record<string, any>} meta
 * @param {RotateOptions} options
 * @returns {Promise<CreateResult>}
 */
async function _graceReplay(oldRefreshToken, record, meta, options) {
  const successor = isString(meta.successor) ? _unsealSuccessor(oldRefreshToken, meta.successor) : null;
  if (successor === null) {
    // The first rotation has not finished recording its successor yet (or the
    // record predates this field): no second lineage may be minted for it.
    throw new JwtError(ErrorCode.REVOKED, 'rotate: refresh token was just rotated; retry with the new token');
  }
  if (isString(meta.familyId) && (await options.refresh.store.has(_tombstoneKey(meta.familyId)))) {
    throw _reused();
  }
  const payload = /** @type {Record<string, unknown>} */ (options.payload || meta.payload || {});
  const signed = await sign(payload, options.secret.access, { ...options.access, returnMetadata: true });
  return {
    accessToken: signed.token,
    refreshToken: successor.token,
    accessExpiresAt: /** @type {Date} */ (signed.expiresAt),
    refreshExpiresAt: new Date(successor.expiresAtSec * 1000),
    familyId: /** @type {string} */ (meta.familyId),
  };
}

// The successor is sealed under a key derived from the spent refresh token, so
// only its holder can read it and a store leak reveals no live token.
const _successorKey = oldToken => Buffer.from(hkdfSync('sha256', oldToken, '', 'exortek-jwt-grace-successor', 32));

/**
 * @param {string} oldToken
 * @param {string} token
 * @param {Date} expiresAt
 * @returns {string}
 */
function _sealSuccessor(oldToken, token, expiresAt) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', _successorKey(oldToken), iv);
  const body = JSON.stringify({ t: token, e: Math.floor(expiresAt.getTime() / 1000) });
  const ct = Buffer.concat([cipher.update(body, 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ct]).toString('base64url');
}

/**
 * @param {string} oldToken
 * @param {string} sealed
 * @returns {{ token: string, expiresAtSec: number } | null}
 */
function _unsealSuccessor(oldToken, sealed) {
  try {
    const raw = Buffer.from(sealed, 'base64url');
    const decipher = createDecipheriv('aes-256-gcm', _successorKey(oldToken), raw.subarray(0, 12));
    decipher.setAuthTag(raw.subarray(12, 28));
    const body = JSON.parse(Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8'));
    return isString(body.t) && isNumber(body.e) ? { token: body.t, expiresAtSec: body.e } : null;
  } catch {
    return null;
  }
}

// A revoked family leaves a tombstone (no familyId metadata, so deleteAll
// for the family never removes it) until the longest-lived refresh expires.
const _tombstoneKey = familyId => `fam-revoked:${familyId}`;

/** @param {RefreshOptions} refresh */
const _tombstoneExpiry = refresh => Math.floor(Date.now() / 1000) + Math.floor(parseDurationSeconds(refresh.expiresIn));

const _reused = () =>
  new JwtError(ErrorCode.REFRESH_REUSED, 'rotate: refresh token family was revoked (reuse detected, RFC 6749 §10.4)');

/**
 * @param {string} refreshToken
 * @param {RevokeOptions} options
 * @returns {Promise<void>}
 */
export async function revoke(refreshToken, options) {
  assertObject(options, 'revoke.options');
  if (options.store == null) {
    throw invalidArgument('revoke.options.store is required');
  }
  assertNonEmptyString(refreshToken, 'revoke.refreshToken');
  const hashFn = resolveHashFn(options, invalidArgument);
  const storeKey = await hashFn(refreshToken);
  await options.store.delete(storeKey);
}

/**
 * @param {string} familyId
 * @param {{ store: Store }} options
 * @returns {Promise<number>}   count of revoked records
 */
export async function revokeAll(familyId, options) {
  assertObject(options, 'revokeAll.options');
  if (options.store == null) {
    throw invalidArgument('revokeAll.options.store is required');
  }
  assertNonEmptyString(familyId, 'revokeAll.familyId');
  return options.store.deleteAll({ familyId });
}

/**
 * Verify an access token minted by `create` / `rotate`. Unlike a bare
 * `jwt.verify`, this refuses a signed refresh token (`typ: 'refresh+jwt'`)
 * even when the verifier happens to hold the refresh key, and pins
 * `access.typ` when the pair was configured with one.
 *
 * @param {string} accessToken
 * @param {{ secret: { access: KeyInput }, access: { alg: string, typ?: string | string[] } } & Omit<import('./claims.js').ClaimsOptions, 'typ'>} options
 * @returns {Promise<import('./verify.js').VerifyResult>}
 */
export async function verifyAccess(accessToken, options) {
  assertObject(options, 'verifyAccess.options');
  assertNonEmptyString(accessToken, 'verifyAccess.accessToken');
  if (!options.secret || options.secret.access === undefined || !options.access || !isString(options.access.alg)) {
    throw invalidArgument('verifyAccess.options must carry secret.access and access.alg');
  }
  const { secret, access, ...claims } = options;
  const result = await verify(accessToken, secret.access, { ...claims, typ: access.typ, alg: [access.alg] });
  if (result.header.typ === REFRESH_TYP || result.payload.kind === 'refresh') {
    throw new JwtError(ErrorCode.INVALID_TYP, 'verifyAccess: a refresh token is not an access token');
  }
  return result;
}

/**
 * Bundled namespace matching the ARCHITECTURE example.
 */
export const tokenPair = Object.freeze({ create, rotate, revoke, revokeAll, verifyAccess });

/**
 * @param {CreateOptions | RotateOptions} options
 */
async function _assertCreateOptions(options) {
  assertObject(options, 'tokenPair.options');
  if (!options.secret || options.secret.access === undefined || options.secret.refresh === undefined) {
    throw invalidArgument('tokenPair.options.secret must be { access, refresh } (both required)');
  }
  if (!options.access || typeof options.access.alg !== 'string') {
    throw invalidArgument('tokenPair.options.access.alg is required');
  }
  // Without `exp` the access token would never expire (and jwt.verify accepts
  // exp-less tokens by default), so it is required rather than defaulted.
  if (options.access.expiresIn === undefined) {
    throw invalidArgument('tokenPair.options.access.expiresIn is required');
  }
  if (!options.refresh) {
    throw invalidArgument('tokenPair.options.refresh is required');
  }
  // `alg` is only consumed on the signed-JWT refresh path (`opaque: false`).
  // The default opaque path mints random bytes and never touches it — so
  // requiring `alg` there was decorative, and now optional.
  if (options.refresh.opaque === false && typeof options.refresh.alg !== 'string') {
    throw invalidArgument('tokenPair.options.refresh.alg is required when refresh.opaque is false');
  }
  // A signed refresh token under the access key is also a valid access
  // token to any verifier holding that key — the two must not share one.
  if (
    options.refresh.opaque === false &&
    (await sameKey(options.secret.access, options.access.alg, options.secret.refresh, options.refresh.alg))
  ) {
    throw invalidArgument(
      'tokenPair.options.secret.refresh must differ from secret.access when refresh.opaque is false',
    );
  }
  if (options.refresh.expiresIn === undefined) {
    throw invalidArgument('tokenPair.options.refresh.expiresIn is required');
  }
  if (options.refresh.store == null || typeof options.refresh.store.add !== 'function') {
    throw invalidArgument('tokenPair.options.refresh.store must implement the Store shape');
  }
}

/**
 * Whether two key inputs are the same key material, whatever shape each
 * arrives in (string, Buffer, KeyObject, JWK in any member order). Both are
 * normalised first; asymmetric keys compare by their public half.
 *
 * @param {KeyInput} a
 * @param {string} algA
 * @param {KeyInput} b
 * @param {string} algB
 * @returns {Promise<boolean>}
 */
async function sameKey(a, algA, b, algB) {
  const [x, y] = await Promise.all([normalizeKey(a, algA, 'sign'), normalizeKey(b, algB, 'sign')]);
  if (x.type === 'secret' || y.type === 'secret') {
    return x.type === y.type && x.equals(y);
  }
  return createPublicKey(x).equals(createPublicKey(y));
}

/**
 * Produce `{ plaintext, storeKey }` for a refresh token. Custom
 * `refresh.generate` wins; otherwise we mint random bytes, encode
 * them, and hash them for storage.
 *
 * @param {RefreshOptions} refresh
 * @param {Record<string, unknown>} payload
 * @param {KeyInput} secret
 * @param {number} expiresAtSec
 * @returns {Promise<{ plaintext: string, storeKey: string }>}
 */
async function _generateRefresh(refresh, payload, secret, expiresAtSec) {
  if (isFunction(refresh.generate)) {
    const result = await refresh.generate();
    if (result == null || typeof result.plaintext !== 'string' || typeof result.storeKey !== 'string') {
      throw invalidArgument('refresh.generate: must return { plaintext, storeKey } strings');
    }
    return result;
  }

  let plaintext;
  if (refresh.opaque === false) {
    // JWT refresh: sign a small payload containing the family reference
    // Explicitly typed (RFC 8725 §3.11) so a verifier with a `typ`
    // allowlist can never mistake it for an access token.
    const signed = await sign({ ...payload, kind: 'refresh' }, secret, {
      alg: refresh.alg,
      typ: REFRESH_TYP,
      expiresIn: expiresAtSec - Math.floor(Date.now() / 1000),
    });
    plaintext = isString(signed) ? signed : signed.token;
  } else {
    const size = refresh.tokenSize ?? 32;
    if (!isInteger(size) || size < MIN_REFRESH_TOKEN_BYTES) {
      throw invalidArgument(`refresh.tokenSize must be an integer of at least ${MIN_REFRESH_TOKEN_BYTES} bytes`);
    }
    const encoder = resolveEncoding(refresh.encoding, invalidArgument);
    plaintext = encoder(randomBuffer(size));
  }

  const hashFn = resolveHashFn(refresh, invalidArgument);
  const storeKey = await hashFn(plaintext);
  return { plaintext, storeKey };
}
