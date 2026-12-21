/**
 * UNSAFE compact-JWS inspection — parses the header and payload without
 * verifying the signature. **Never gate authorisation on this.**
 *
 * Use case: extracting `kid` before choosing a key resolver; debugging
 * a token from a log. Anything real must go through `verify`.
 */

import { JwsError, ErrorCode } from './internal/errors.js';
import { resolveB64 } from './internal/crit.js';
import { splitCompact, decodePayload } from './internal/compact.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './internal/base64url.js';

/**
 * @typedef {Object} DecodedJws
 * @property {Record<string, unknown>} header
 * @property {unknown} payload
 * @property {Buffer} signature
 */

/**
 * @param {string} token
 * @returns {DecodedJws}
 */
export function decode(token) {
  const { encHeader, encPayload, encSig } = splitCompact(token);
  const header = /** @type {Record<string, unknown>} */ (b64uDecodeJson(encHeader, 'header'));
  const payload = decodePayload(resolveB64(header), encPayload);
  const signature = b64uDecode(encSig);
  return { header, payload, signature };
}

/**
 * Return only the protected header. Handy for `kid` / `alg` extraction
 * before calling `verify` with a resolver.
 *
 * @param {string} token
 * @returns {Record<string, unknown>}
 */
export function decodeProtectedHeader(token) {
  if (typeof token !== 'string') {
    throw new JwsError(ErrorCode.INVALID_TOKEN, 'decodeProtectedHeader: expected a string token');
  }
  const dot = token.indexOf('.');
  if (dot === -1) {
    throw new JwsError(ErrorCode.INVALID_TOKEN, 'decodeProtectedHeader: token is not a compact JWS (no "." separator)');
  }
  return /** @type {Record<string, unknown>} */ (b64uDecodeJson(token.slice(0, dot), 'header'));
}
