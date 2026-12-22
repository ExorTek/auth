import { makeSplitCompact } from '@exortek/shared/jose-sig';
import { JwsError, ErrorCode } from './errors.js';
import { decode as b64uDecode, decodeJson as b64uDecodeJson } from './base64url.js';

/**
 * Split a compact JWS into its three base64url segments. Shared by
 * `decode` and `verify`.
 */
export const splitCompact = makeSplitCompact(JwsError, ErrorCode, 'compact JWS');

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
