/**
 * Token codec for `@exortek/challenge`.
 *
 * Format:
 *
 *     <prefix>.<base64url(JSON payload)>.<base64url(HMAC-SHA256 tag)>
 *
 * The default prefix is {@link DEFAULT_PREFIX} (`chall_v1`) — deliberately
 * unlike a JWT so the two token families cannot be confused at a call
 * site. Callers may override it (e.g. `'server_challenge'`,
 * `'myapp_v1'`) to brand the wire format for a specific service; the
 * same prefix must be used at create and verify time, or verification
 * returns `reason: 'malformed'`.
 *
 * HMAC covers `<prefix>.<b64u payload>` — the same string the caller
 * received minus the trailing tag. Any change to prefix or payload
 * invalidates the signature; a token minted with one prefix cannot be
 * accepted under another even by the same secret.
 */

import { assertPrefix as assertTokenPrefix, decodeToken, newTokenId, signToken } from '@exortek/shared/signed-token';

export const DEFAULT_PREFIX = 'chall_v1';

/**
 * Assert a prefix is well-shaped. Throws via the caller's `invalidArg`
 * function so `createChallenge` / `verifyChallenge` can raise
 * `ChallengeError` with `INVALID_PREFIX` — this module stays free of the
 * error class dependency.
 *
 * @param {string} prefix
 * @param {string} name
 * @param {(msg: string) => Error} invalidArg
 * @returns {string}
 */
export function assertPrefix(prefix, name, invalidArg) {
  return assertTokenPrefix(prefix, name, invalidArg);
}

/**
 * Random ID for the token's `jti` claim — 128 bits of entropy, encoded
 * as 22 base64url characters. Used as the store key for single-use
 * enforcement, so it must be unpredictable and unique per token.
 *
 * @returns {string}
 */
export function newJti() {
  return newTokenId();
}

/**
 * Sign a payload with `secret` and return the compact token string.
 *
 * @param {object} payload
 * @param {Buffer} secret     32+ raw bytes; caller validates length.
 * @param {string} [prefix]   Wire prefix; defaults to {@link DEFAULT_PREFIX}.
 * @returns {string}
 */
export function sign(payload, secret, prefix = DEFAULT_PREFIX) {
  return signToken(payload, secret, prefix);
}

/**
 * Parse + HMAC-verify a token. Returns the decoded payload on success,
 * or a reason string on any failure. Never throws on user-input
 * problems — a wrong token is a normal auth outcome.
 *
 * @param {string} token
 * @param {Buffer | Buffer[]} secret  One secret, or every secret still accepted.
 * @param {string} [prefix]   Expected prefix; defaults to {@link DEFAULT_PREFIX}.
 * @returns {{ payload: object } | { reason: 'malformed' | 'bad_signature' }}
 */
export function decode(token, secret, prefix = DEFAULT_PREFIX) {
  return decodeToken(token, secret, prefix);
}
