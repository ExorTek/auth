/**
 * Compact HMAC-SHA256 token codec shared by the token-family packages.
 *
 * Format:
 *
 *     <prefix>.<base64url(JSON payload)>.<base64url(HMAC-SHA256 tag)>
 *
 * The tag covers `<prefix>.<b64u payload>`, so neither part can change and a
 * token minted under one prefix is not accepted under another.
 *
 * The format is on the wire: changing anything here invalidates every
 * outstanding token. Errors are the caller's: {@link assertPrefix} takes a
 * factory, and {@link decodeToken} returns a reason instead of throwing.
 */

import { randomBytes } from 'node:crypto';
import * as b64u from './base64url.js';
import { hmac } from './hmac.js';
import { isArray, isObject, isString } from './predicates.js';
import { timingSafeEqual } from './timing-safe.js';

// Printable ASCII, no `.` (delimiter), no whitespace. Length capped so a
// misused prefix can't grow the token unboundedly.
const PREFIX_RE = /^[A-Za-z0-9_-]{1,32}$/;

/**
 * Assert a prefix is well-shaped. Throws what `invalidArg` returns.
 *
 * @param {string} prefix
 * @param {string} name
 * @param {(msg: string) => Error} invalidArg
 * @returns {string}
 */
export function assertPrefix(prefix, name, invalidArg) {
  if (!isString(prefix) || !PREFIX_RE.test(prefix)) {
    throw invalidArg(
      `${name} must match /^[A-Za-z0-9_-]{1,32}$/ (letters, digits, '_' or '-', 1-32 chars — no '.' since it's the token delimiter); got ${JSON.stringify(prefix)}`,
    );
  }
  return prefix;
}

/**
 * Random 128-bit token id as 22 base64url characters.
 *
 * @returns {string}
 */
export function newTokenId() {
  return b64u.encode(randomBytes(16));
}

/**
 * @param {string | Buffer} key
 * @param {string | Buffer} data
 * @returns {Buffer}
 */
export function hmacSha256(key, data) {
  return /** @type {Buffer} */ (hmac('sha256', key, data));
}

/**
 * @param {object} payload
 * @param {string | Buffer} key  Caller validates length.
 * @param {string} prefix
 * @returns {string}
 */
export function signToken(payload, key, prefix) {
  const body = `${prefix}.${b64u.encodeJson(payload)}`;
  return `${body}.${b64u.encode(hmacSha256(key, body))}`;
}

/**
 * Parse + HMAC-verify a token. Never throws on a bad token.
 *
 * With a list of keys, every one is tried even after a match, so timing does
 * not tell which key signed the token.
 *
 * @param {string} token
 * @param {string | Buffer | (string | Buffer)[]} key  One key, or every key still accepted.
 * @param {string} prefix  Expected prefix.
 * @returns {{ payload: object } | { reason: 'malformed' | 'bad_signature' }}
 */
export function decodeToken(token, key, prefix) {
  if (!isString(token) || token.length === 0) {
    return { reason: 'malformed' };
  }
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== prefix) {
    return { reason: 'malformed' };
  }
  const [, encodedPayload, encodedTag] = parts;
  let tag;
  try {
    tag = b64u.decode(encodedTag);
  } catch {
    return { reason: 'malformed' };
  }
  let matched = false;
  for (const candidate of isArray(key) ? key : [key]) {
    const expected = hmacSha256(candidate, `${prefix}.${encodedPayload}`);
    matched = timingSafeEqual(tag, expected) || matched;
  }
  if (!matched) {
    return { reason: 'bad_signature' };
  }
  let payload;
  try {
    payload = b64u.decodeJson(encodedPayload);
  } catch {
    return { reason: 'malformed' };
  }
  if (!isObject(payload)) {
    return { reason: 'malformed' };
  }
  return { payload };
}
