/**
 * UNSAFE compact-JWS inspection — parses the header and payload without
 * verifying the signature. **Never gate authorisation on this.**
 *
 * Use case: extracting `kid` before choosing a key resolver; debugging
 * a token from a log. Anything real must go through `verify`.
 */

import { makeDecodeProtectedHeader } from '@exortek/shared/jose-sig';
import { isObject } from '@exortek/shared/predicates';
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
  if (!isObject(header)) {
    throw new JwsError(ErrorCode.INVALID_HEADER, 'decode: protected header must be a JSON object');
  }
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
export const decodeProtectedHeader = makeDecodeProtectedHeader(JwsError, ErrorCode, b64uDecodeJson);
