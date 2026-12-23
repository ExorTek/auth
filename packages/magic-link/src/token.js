/**
 * Token codec for `@exortek/magic-link`.
 *
 * Format:
 *
 *     <prefix>.<base64url(JSON payload)>.<base64url(HMAC-SHA256 tag)>
 *
 * Payload is intentionally minimal — `{ id, iat, exp, eh? }`:
 *
 * - `id`  — 128-bit random. Used as the store lookup key for
 *   single-use enforcement. Not a secret on its own; the HMAC gates
 *   authenticity.
 * - `iat` / `exp` — seconds since epoch. Enforced on verify.
 * - `eh`  — optional HMAC-SHA256 of the email, keyed by the email
 *   sub-key. Present when `hashEmail: true` (default). Lets
 *   `verifyMagicLink` short-circuit a wrong-email reject before ever
 *   touching the store; also gives us cross-check against a poisoned
 *   store row.
 *
 * The email itself never appears in the URL — only in the store.
 * `redirectTo` (if any) also stays in the store, not the URL, so it
 * cannot be tampered with by editing the link.
 *
 * Keys: the secret is never used directly by the v2 format. It derives
 * two independent sub-keys, one for the token tag and one for `eh`
 * (see {@link deriveKeys}).
 *
 * v1 compatibility: `mlink_v1` tokens (and custom-prefix tokens issued
 * before v2) used the raw secret for both. They still verify until they
 * expire; they are never issued anymore.
 *
 * Default prefix is {@link DEFAULT_PREFIX} (`mlink_v2`). Callers may
 * override it (e.g. `'login_v1'`) — the same prefix must be used at
 * create and verify time or verification returns `reason: 'malformed'`.
 */

import { createHash } from 'node:crypto';

import * as b64u from '@exortek/shared/base64url';
import { isString } from '@exortek/shared/predicates';
import {
  assertPrefix as assertTokenPrefix,
  decodeToken,
  hmacSha256,
  newTokenId,
  signToken,
} from '@exortek/shared/signed-token';

export const DEFAULT_PREFIX = 'mlink_v2';
/** Default prefix of the raw-secret format. Verified, never issued. */
export const LEGACY_PREFIX = 'mlink_v1';

// Domain-separation labels. Part of the wire format: changing one
// invalidates every outstanding token.
const SIG_LABEL = 'exortek/magic-link/v2/sig';
const EMAIL_LABEL = 'exortek/magic-link/v2/email';

/**
 * @param {string} prefix
 * @param {string} name
 * @param {(msg: string) => Error} invalidArg
 * @returns {string}
 */
export function assertPrefix(prefix, name, invalidArg) {
  return assertTokenPrefix(prefix, name, invalidArg);
}

/**
 * Random 128-bit id encoded as 22 base64url characters. Used as the
 * store key for single-use enforcement, so it must be unpredictable
 * and unique per link.
 *
 * @returns {string}
 */
export function newId() {
  return newTokenId();
}

/** How many secrets' sub-keys {@link deriveKeys} keeps. */
export const KEY_CACHE_SIZE = 16;

// SHA-256 of the secret → its sub-keys, least recently used first. Keyed by a
// digest so the raw secret is never held as a map key.
/** @type {Map<string, Readonly<{ sig: Buffer, email: Buffer }>>} */
const keyCache = new Map();

/**
 * Derive the v2 sub-keys from the link secret. An app uses one secret (two
 * during a rotation), so the sub-keys of the last {@link KEY_CACHE_SIZE}
 * secrets are kept instead of re-derived on every create and verify.
 *
 * @param {string | Buffer} secret
 * @returns {Readonly<{ sig: Buffer, email: Buffer }>}
 */
export function deriveKeys(secret) {
  const id = createHash('sha256').update(secret).digest('base64');
  let keys = keyCache.get(id);
  if (keys) {
    keyCache.delete(id);
  } else {
    keys = Object.freeze({ sig: hmacSha256(secret, SIG_LABEL), email: hmacSha256(secret, EMAIL_LABEL) });
    if (keyCache.size >= KEY_CACHE_SIZE) {
      keyCache.delete(/** @type {string} */ (keyCache.keys().next().value));
    }
  }
  keyCache.set(id, keys);
  return keys;
}

/**
 * `HMAC-SHA256(key, email)` in base64url — the `eh` claim for a given
 * key: the email sub-key for v2, the raw secret for v1. Not a KDF —
 * email is a low-entropy identifier and the whole payload is
 * HMAC-signed, so a fast hash is enough.
 *
 * @param {string | Buffer} key
 * @param {string} email
 * @returns {string}
 */
export function emailDigest(key, email) {
  return b64u.encode(hmacSha256(key, email));
}

/**
 * The `eh` (email hash) claim of a token issued with `secret`:
 * `HMAC-SHA256(HMAC-SHA256(secret, 'exortek/magic-link/v2/email'), email)`
 * in base64url. The secret keying keeps two apps' hashes distinct even
 * for the same email address.
 *
 * @param {string | Buffer} secret
 * @param {string} email
 * @returns {string}
 */
export function hashEmailValue(secret, email) {
  return emailDigest(deriveKeys(secret).email, email);
}

/**
 * Sign a payload with `key` and return the compact token string.
 *
 * @param {object} payload
 * @param {Buffer} key        Signature sub-key from {@link deriveKeys}.
 * @param {string} [prefix]   Defaults to {@link DEFAULT_PREFIX}.
 * @returns {string}
 */
export function sign(payload, key, prefix = DEFAULT_PREFIX) {
  return signToken(payload, key, prefix);
}

/**
 * Parse + HMAC-verify a token. Returns the decoded payload on success,
 * or a reason string on any failure. Never throws.
 *
 * @param {string} token
 * @param {Buffer} key
 * @param {string} [prefix]
 * @returns {{ payload: object } | { reason: 'malformed' | 'bad_signature' }}
 */
export function decode(token, key, prefix = DEFAULT_PREFIX) {
  return decodeToken(token, key, prefix);
}

/**
 * {@link decode} across both formats. `emailKey` in a successful result
 * is the key the token's `eh` claim was computed with.
 *
 * With a default prefix (either version) the token's own prefix picks
 * the key, so a tag never verifies under the other version's key. A
 * custom prefix carries no version: the sub-key is tried first, then
 * the raw secret for links issued before v2. With `acceptLegacy` false
 * the raw secret is never tried and an `mlink_v1` token is a bad signature.
 *
 * @param {string} token
 * @param {Buffer} secret
 * @param {string} prefix
 * @param {boolean} [acceptLegacy=true]
 * @returns {{ payload: object, emailKey: Buffer } | { reason: 'malformed' | 'bad_signature' }}
 */
export function decodeVersioned(token, secret, prefix, acceptLegacy = true) {
  const keys = deriveKeys(secret);
  if (isDefaultPrefix(prefix)) {
    const isV2 = isString(token) && token.startsWith(`${DEFAULT_PREFIX}.`);
    if (!isV2 && !acceptLegacy) {
      const isV1 = isString(token) && token.startsWith(`${LEGACY_PREFIX}.`);
      return { reason: isV1 ? 'bad_signature' : 'malformed' };
    }
    const parsed = isV2 ? decode(token, keys.sig, DEFAULT_PREFIX) : decode(token, secret, LEGACY_PREFIX);
    return 'reason' in parsed ? parsed : { payload: parsed.payload, emailKey: isV2 ? keys.email : secret };
  }
  const parsed = decode(token, keys.sig, prefix);
  if (!('reason' in parsed)) {
    return { payload: parsed.payload, emailKey: keys.email };
  }
  if (parsed.reason !== 'bad_signature' || !acceptLegacy) {
    return parsed;
  }
  const legacy = decode(token, secret, prefix);
  return 'reason' in legacy ? legacy : { payload: legacy.payload, emailKey: secret };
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
