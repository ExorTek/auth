/**
 * `base64url` codec — RFC 4648 §5. Wraps the shared implementation so
 * failures surface as typed `JwtError` for the package's public API.
 */

import * as sb from '@exortek/shared/base64url';
import { JwtError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

export function encode(bytes) {
  try {
    return sb.encode(bytes);
  } catch (err) {
    throw invalidArgument(err.message, { cause: err });
  }
}

export function encodeJson(value) {
  return sb.encodeJson(value);
}

export function decode(text) {
  try {
    return sb.decode(text);
  } catch (err) {
    throw new JwtError(ErrorCode.INVALID_TOKEN, err.message);
  }
}

/**
 * @param {string} text
 * @param {'header' | 'payload'} label  Picks the error code: INVALID_HEADER or INVALID_PAYLOAD.
 */
export function decodeJson(text, label) {
  try {
    return sb.decodeJson(text);
  } catch (err) {
    const where = label ? `${label}: ` : '';
    const code = label === 'payload' ? ErrorCode.INVALID_PAYLOAD : ErrorCode.INVALID_HEADER;
    throw new JwtError(code, `${where}${err.message}`, { cause: err });
  }
}
