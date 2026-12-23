/**
 * Access + refresh token pair with **reuse detection** — the killer
 * feature of this package. Refresh rotation follows RFC 6749 §10.4:
 * if the same refresh token is submitted twice outside the network-race
 * grace window, the entire family (all refresh tokens tied to that
 * user session) is revoked and `REFRESH_REUSED` raised.
 *
 * Subpath entry point (`@exortek/jwt/token-pair`).
 */

import { createPublicKey } from 'node:crypto';

import { createTokenPair } from '@exortek/shared/token-pair';
import { isString } from '@exortek/shared/predicates';

import { JwtError, ErrorCode } from './internal/errors.js';
import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { normalizeKey } from './internal/keys.js';
import { sign } from './sign.js';
import { verify } from './verify.js';

const REFRESH_TYP = 'refresh+jwt';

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
 * @property {string | number} [expiresIn]   lifetime of the family tombstone when a rotated token's family is revoked; set it to `refresh.expiresIn`. Default 30 days.
 *
 * @typedef {Object} RevokeAllOptions
 * @property {Store} store
 * @property {string | number} [expiresIn]   lifetime of the family tombstone; set it to `refresh.expiresIn`. Default 30 days.
 */

const pair = createTokenPair({
  ErrorClass: JwtError,
  codes: { REVOKED: ErrorCode.REVOKED, REFRESH_REUSED: ErrorCode.REFRESH_REUSED, STORE_ERROR: ErrorCode.STORE_ERROR },
  guards: { assertObject, assertNonEmptyString, invalidArgument },
  graceLabel: 'exortek-jwt-grace-successor',
  assertFormatOptions: _assertCreateOptions,
  async mintAccess(payload, secret, access) {
    const signed = /** @type {{ token: string, expiresAt?: Date }} */ (
      await sign(payload, secret, { ...access, returnMetadata: true })
    );
    return { token: signed.token, expiresAt: /** @type {Date} */ (signed.expiresAt) };
  },
  async mintSignedRefresh(payload, secret, refresh, expiresInSec) {
    // Explicitly typed (RFC 8725 §3.11) so a verifier with a `typ`
    // allowlist can never mistake it for an access token.
    const signed = await sign({ ...payload, kind: 'refresh' }, secret, {
      alg: refresh.alg,
      typ: REFRESH_TYP,
      expiresIn: expiresInSec,
    });
    return isString(signed) ? signed : signed.token;
  },
});

/**
 * @param {Record<string, unknown>} payload
 * @param {CreateOptions} options
 * @returns {Promise<CreateResult>}
 */
export const create = pair.create;

/**
 * Rotate a refresh token — issues a new access + refresh pair and
 * marks the old refresh as consumed. Second use of the same refresh
 * (outside the network-race grace window) triggers reuse detection:
 * the entire family (every refresh with the same `familyId`) is
 * revoked and `REFRESH_REUSED` raised.
 *
 * Built-in stores (memory + redis) rotate atomically: the successor is
 * minted first, then one store step (a Lua script on Redis) stamps the old
 * token used and stores the successor, unless the token was already used
 * or its family revoked. A failure leaves the old token usable. Custom
 * stores without `rotate()` use `markUsed()` (or an in-process per-key
 * mutex) and put the old token back to unused when no successor was stored.
 *
 * @param {string} oldRefreshToken
 * @param {RotateOptions} options
 * @returns {Promise<CreateResult>}
 */
export const rotate = pair.rotate;

/**
 * Revoke one refresh token. A token that was already rotated revokes its
 * whole family, since its successor is still live.
 *
 * @param {string} refreshToken
 * @param {RevokeOptions} options
 * @returns {Promise<void>}
 */
export const revoke = pair.revoke;

/**
 * Revoke every refresh token of a family. A tombstone written first also
 * stops a rotation of the family that is in flight.
 *
 * @param {string} familyId
 * @param {RevokeAllOptions} options
 * @returns {Promise<number>}   count of revoked records
 */
export const revokeAll = pair.revokeAll;

/**
 * Verify an access token minted by `create` / `rotate`. Unlike a bare
 * `jwt.verify`, this refuses a signed refresh token (`typ: 'refresh+jwt'`)
 * even when the verifier happens to hold the refresh key, and pins
 * `access.typ` when the pair was configured with one (a top-level `typ`
 * applies when `access.typ` is unset).
 *
 * @param {string} accessToken
 * @param {{ secret: { access: KeyInput }, access: { alg: string, typ?: string | string[] } } & import('./claims.js').ClaimsOptions} options
 * @returns {Promise<import('./verify.js').VerifyResult>}
 */
export async function verifyAccess(accessToken, options) {
  assertObject(options, 'verifyAccess.options');
  assertNonEmptyString(accessToken, 'verifyAccess.accessToken');
  if (!options.secret || options.secret.access === undefined || !options.access || !isString(options.access.alg)) {
    throw invalidArgument('verifyAccess.options must carry secret.access and access.alg');
  }
  const { secret, access, ...claims } = options;
  // `access.typ` wins; a top-level `typ` (the jwt.verify spelling) is honoured when it is unset.
  const typ = access.typ ?? claims.typ;
  const result = await verify(accessToken, secret.access, { ...claims, typ, alg: [access.alg] });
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
    (await sameKey(
      options.secret.access,
      /** @type {string} */ (options.access.alg),
      options.secret.refresh,
      /** @type {string} */ (options.refresh.alg),
    ))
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
