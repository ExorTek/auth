/**
 * Access + refresh token pair with **reuse detection** — the same
 * rotation-safety story `@exortek/jwt` ships, on PASETO tokens. Refresh
 * rotation follows RFC 6749 §10.4: if a refresh token is submitted twice
 * outside the network-race grace window, the whole family (every refresh
 * tied to that session) is revoked and `REFRESH_REUSED` raised.
 *
 * The access token's purpose is the caller's choice — `access.purpose`
 * is `'local'` (v4.local, encrypted; the default and safest for tokens
 * your own services read) or `'public'` (v4.public, signed; when a
 * separate relying party must verify it).
 */

import { createTokenPair } from '@exortek/shared/token-pair';
import { isFunction, isNullish } from '@exortek/shared/predicates';

import { PasetoError, ErrorCode } from './internal/errors.js';
import { assertNonEmptyString, assertObject, invalidArgument } from './internal/guards.js';
import { parseDurationSeconds } from './internal/duration.js';
import { encrypt } from './local.js';
import { sign } from './public.js';
import { PasetoKey } from './key.js';

/**
 * @typedef {import('./internal/memory-store.js').Store} Store
 *
 * @typedef {Object} AccessOptions
 * @property {'local' | 'public'} [purpose='local']   token purpose
 * @property {string | number} expiresIn              REQUIRED.
 * @property {string} [issuer]
 * @property {string} [subject]
 * @property {string} [audience]
 * @property {Record<string, unknown> | string} [footer]
 * @property {string | Uint8Array} [assertion]
 *
 * @typedef {Object} RefreshOptions
 * @property {string | number} expiresIn              REQUIRED.
 * @property {boolean} [opaque=true]                  false → a signed/encrypted PASETO refresh.
 * @property {'local' | 'public'} [purpose='local']   purpose when opaque:false.
 * @property {number} [tokenSize=32]                  opaque token byte length, minimum 16.
 * @property {string} [encoding='base64url']          'base64url' | 'base64' | 'hex' | 'crockford' | 'uuid'.
 * @property {string} [hashAlgo='sha256']             'sha256' | 'sha384' | 'sha512'.
 * @property {(pt: string) => string | Promise<string>} [hashFn]
 * @property {() => Promise<{ plaintext: string, storeKey: string }>} [generate]
 * @property {Store} store                            REQUIRED.
 *
 * @typedef {Object} SecretPair
 * @property {PasetoKey} access     a v4 `local` key (or `secret` for `access.purpose: 'public'`)
 * @property {PasetoKey} [refresh]  required, and distinct from `access`, when `refresh.opaque` is false
 *
 * @typedef {Object} CreateOptions
 * @property {SecretPair} secret
 * @property {AccessOptions} access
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
 * @property {AccessOptions} access
 * @property {RefreshOptions} refresh
 * @property {boolean} [detectReuse=true]
 * @property {number | string} [reuseWindow=0]        grace for network races; seconds for a bare number, or a duration string
 * @property {Record<string, unknown>} [payload]      override stored payload
 */

/**
 * Mint a token in the requested purpose.
 *
 * @param {Record<string, unknown>} payload
 * @param {PasetoKey} secret
 * @param {AccessOptions} access
 * @returns {string}
 */
function mintToken(payload, secret, access) {
  const { purpose = 'local', ...opts } = access;
  if (purpose === 'public') {
    return sign(payload, secret, opts);
  }
  if (purpose === 'local') {
    return encrypt(payload, secret, opts);
  }
  throw invalidArgument(`access.purpose must be 'local' or 'public', got ${JSON.stringify(purpose)}`);
}

const pair = createTokenPair({
  ErrorClass: PasetoError,
  codes: { REVOKED: ErrorCode.REVOKED, REFRESH_REUSED: ErrorCode.REFRESH_REUSED, STORE_ERROR: ErrorCode.STORE_ERROR },
  guards: { assertObject, assertNonEmptyString, invalidArgument },
  graceLabel: 'exortek-paseto-grace-successor',
  assertFormatOptions: _assertCreateOptions,
  // Token-pair durations are seconds (a bare number means seconds), while
  // encrypt/sign read a bare number as milliseconds — hand them an explicit
  // unit so the token's `exp` matches accessExpiresAt.
  mintAccess(payload, secret, access) {
    const ttl = Math.floor(parseDurationSeconds(access.expiresIn));
    const expiresAt = new Date((Math.floor(Date.now() / 1000) + ttl) * 1000);
    return { token: mintToken(payload, secret, { ...access, expiresIn: `${ttl}s` }), expiresAt };
  },
  mintSignedRefresh(payload, secret, refresh, expiresInSec) {
    return mintToken({ ...payload, kind: 'refresh' }, secret, {
      purpose: refresh.purpose ?? 'local',
      expiresIn: `${expiresInSec}s`,
    });
  },
});

/**
 * @param {Record<string, unknown>} payload
 * @param {CreateOptions} options
 * @returns {Promise<CreateResult>}
 */
export const create = pair.create;

/**
 * Rotate a refresh token — issue a fresh pair and consume the old
 * refresh. A second use of the same refresh (outside the grace window)
 * revokes the whole family and raises `REFRESH_REUSED` (RFC 6749 §10.4).
 * Built-in stores rotate atomically: the successor is minted first, then
 * one store step (a Lua script on Redis) stamps the old token used and
 * stores the successor, unless the token was already used or its family
 * revoked. A failure leaves the old token usable. Custom stores without
 * `rotate()` use `markUsed()` (or an in-process per-key mutex).
 *
 * @param {string} oldRefreshToken
 * @param {RotateOptions} options
 * @returns {Promise<CreateResult>}
 */
export const rotate = pair.rotate;

/**
 * Revoke one refresh token. A token that was already rotated revokes its
 * whole family, since its successor is still live. `expiresIn` is the
 * lifetime of that family tombstone (set it to `refresh.expiresIn`; default
 * 30 days).
 *
 * @param {string} refreshToken
 * @param {{ store: Store, hashAlgo?: string, hashFn?: (pt: string) => string | Promise<string>, expiresIn?: string | number }} options
 * @returns {Promise<void>}
 */
export const revoke = pair.revoke;

/**
 * Revoke every refresh token of a family. A tombstone written first also
 * stops a rotation of the family that is in flight. `expiresIn` is its
 * lifetime (set it to `refresh.expiresIn`; default 30 days).
 *
 * @param {string} familyId
 * @param {{ store: Store, expiresIn?: string | number }} options
 * @returns {Promise<number>} count of revoked records
 */
export const revokeAll = pair.revokeAll;

/**
 * Bundled namespace matching the ARCHITECTURE example.
 */
export const tokenPair = Object.freeze({ create, rotate, revoke, revokeAll });

/** @param {CreateOptions | RotateOptions} options */
function _assertCreateOptions(options) {
  assertObject(options, 'tokenPair.options');
  if (!options.secret || options.secret.access === undefined) {
    throw invalidArgument('tokenPair.options.secret must be { access, refresh? } (access required)');
  }
  if (!options.access || options.access.expiresIn === undefined) {
    throw invalidArgument('tokenPair.options.access.expiresIn is required');
  }
  if (!options.refresh) {
    throw invalidArgument('tokenPair.options.refresh is required');
  }
  if (options.refresh.opaque === false && options.secret.refresh === undefined) {
    throw invalidArgument('tokenPair.options.secret.refresh is required when refresh.opaque is false');
  }
  // A PASETO refresh token under the access key would also decrypt /
  // verify as an access token — the two must not share one.
  if (options.refresh.opaque === false && sameKey(options.secret.access, options.secret.refresh)) {
    throw invalidArgument(
      'tokenPair.options.secret.refresh must differ from secret.access when refresh.opaque is false',
    );
  }
  if (options.refresh.expiresIn === undefined) {
    throw invalidArgument('tokenPair.options.refresh.expiresIn is required');
  }
  if (isNullish(options.refresh.store) || !isFunction(options.refresh.store.add)) {
    throw invalidArgument('tokenPair.options.refresh.store must implement the Store shape');
  }
}

/**
 * @param {unknown} a
 * @param {unknown} b
 * @returns {boolean}
 */
function sameKey(a, b) {
  if (a === b) {
    return true;
  }
  return a instanceof PasetoKey && b instanceof PasetoKey && a.export().equals(b.export());
}
