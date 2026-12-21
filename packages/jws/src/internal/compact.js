import { JwsError, ErrorCode } from './errors.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './base64url.js';

/**
 * Split a compact JWS into its three base64url segments. Shared by
 * `decode` and `verify`.
 *
 * @param {string} token
 * @returns {{ encHeader: string, encPayload: string, encSig: string }}
 */
export function splitCompact(token) {
  if (typeof token !== 'string') {
    throw new JwsError(ErrorCode.INVALID_TOKEN, 'compact JWS: expected a string token');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new JwsError(ErrorCode.INVALID_TOKEN, `compact JWS: expected 3 "."-separated segments, got ${parts.length}`);
  }
  const [encHeader, encPayload, encSig] = parts;
  return { encHeader, encPayload, encSig };
}

/**
 * Payload decoding shared by `decode` and `verify`. Honours RFC 7797
 * (`b64: false` unencoded payload) and falls back to raw bytes if the
 * value isn't JSON.
 *
 * @param {boolean} b64
 * @param {string} encPayload
 */
export function decodePayload(b64, encPayload) {
  if (!b64) {
    // RFC 7797: the compact segment is the payload as-is, no base64url step.
    return encPayload;
  }
  try {
    return b64uDecodeJson(encPayload, 'payload');
  } catch {
    // Non-JSON payload — hand back the raw bytes.
    return b64uDecode(encPayload);
  }
}
