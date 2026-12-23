/**
 * **UNSAFE** JWT inspection — parses header + payload + signature
 * without verifying anything. Use for `kid` extraction before picking
 * a key resolver, or debugging a token from a log. Never gate
 * authorisation on this.
 */

import { makeDecodeProtectedHeader } from '@exortek/shared/jose-sig';
import { isObject } from '@exortek/shared/predicates';
import { JwtError, ErrorCode } from './internal/errors.js';
import { splitCompact } from './internal/compact.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './internal/base64url.js';

/**
 * @typedef {Object} DecodedJwt
 * @property {Record<string, unknown>} header
 * @property {Record<string, unknown>} payload
 * @property {Buffer} signature
 */

/**
 * @param {string} token
 * @returns {DecodedJwt}
 */
export function decode(token) {
  const { encHeader, encPayload, encSig } = splitCompact(token);
  const header = /** @type {Record<string, unknown>} */ (b64uDecodeJson(encHeader, 'header'));
  if (!isObject(header)) {
    throw new JwtError(ErrorCode.INVALID_HEADER, 'decode: protected header must be a JSON object');
  }
  const payload = /** @type {Record<string, unknown>} */ (b64uDecodeJson(encPayload, 'payload'));
  const signature = b64uDecode(encSig);
  return { header, payload, signature };
}

/**
 * @param {string} token
 * @returns {Record<string, unknown>}
 */
export const decodeProtectedHeader = makeDecodeProtectedHeader(JwtError, ErrorCode, b64uDecodeJson);
