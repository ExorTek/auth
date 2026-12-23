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
 *
 * Key: the v2 format never uses the secret directly. It signs with
 * `HMAC-SHA256(secret, 'exortek/challenge/v2/sig')` (see
 * {@link deriveSigKey}), so a secret shared with another token family
 * cannot make that family's tokens verify as challenges.
 *
 * v1 compatibility: `chall_v1` tokens (and custom-prefix tokens issued
 * before v2) were signed with the raw secret. They still verify until they
 * expire; they are never issued anymore. The raw-secret path is removed in
 * the next major release.
 */

import { isString } from '@exortek/shared/predicates';
import {
  assertPrefix as assertTokenPrefix,
  decodeToken,
  hmacSha256,
  newTokenId,
  signToken,
} from '@exortek/shared/signed-token';

export const DEFAULT_PREFIX = 'chall_v2';
/** Default prefix of the raw-secret format. Verified, never issued. */
export const LEGACY_PREFIX = 'chall_v1';

// Domain-separation label. Part of the wire format: changing it
// invalidates every outstanding token.
const SIG_LABEL = 'exortek/challenge/v2/sig';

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
 * The v2 signature key of a secret.
 *
 * @param {Buffer} secret
 * @returns {Buffer}
 */
export function deriveSigKey(secret) {
  return hmacSha256(secret, SIG_LABEL);
}

/**
 * Whether `prefix` names the built-in format rather than a custom one.
 *
 * @param {string} prefix
 * @returns {boolean}
 */
export function isDefaultPrefix(prefix) {
  return prefix === DEFAULT_PREFIX || prefix === LEGACY_PREFIX;
}

/**
 * Sign a payload with `key` and return the compact token string. Low-level:
 * `key` is used as is. {@link signVersioned} is what `createChallenge` calls.
 *
 * @param {object} payload
 * @param {Buffer} key        The HMAC key; caller validates length.
 * @param {string} [prefix]   Wire prefix; defaults to {@link DEFAULT_PREFIX}.
 * @returns {string}
 */
export function sign(payload, key, prefix = DEFAULT_PREFIX) {
  return signToken(payload, key, prefix);
}

/**
 * Mint a v2 token: signed with the sub-key of `secret`. A default prefix
 * (either version) always produces `chall_v2`.
 *
 * @param {object} payload
 * @param {Buffer} secret     32+ raw bytes; caller validates length.
 * @param {string} prefix
 * @returns {string}
 */
export function signVersioned(payload, secret, prefix) {
  return signToken(payload, deriveSigKey(secret), isDefaultPrefix(prefix) ? DEFAULT_PREFIX : prefix);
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

/**
 * {@link decode} across both formats.
 *
 * With a default prefix (either version) the token's own prefix picks the
 * key, so a tag never verifies under the other version's key. A custom
 * prefix carries no version: the sub-keys are tried first, then the raw
 * secrets for tokens issued before v2.
 *
 * @param {string} token
 * @param {Buffer[]} secrets  Every secret still accepted.
 * @param {string} prefix
 * @returns {{ payload: object } | { reason: 'malformed' | 'bad_signature' }}
 */
export function decodeVersioned(token, secrets, prefix) {
  const subKeys = secrets.map(deriveSigKey);
  if (isDefaultPrefix(prefix)) {
    return isString(token) && token.startsWith(`${DEFAULT_PREFIX}.`)
      ? decodeToken(token, subKeys, DEFAULT_PREFIX)
      : decodeToken(token, secrets, LEGACY_PREFIX);
  }
  const parsed = decodeToken(token, subKeys, prefix);
  if (!('reason' in parsed) || parsed.reason !== 'bad_signature') {
    return parsed;
  }
  return decodeToken(token, secrets, prefix);
}
