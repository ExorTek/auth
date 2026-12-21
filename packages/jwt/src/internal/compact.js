import { JwtError, ErrorCode } from './errors.js';

/**
 * Split a compact JWT into its three base64url segments. Shared by
 * `decode`, `verify` and `peek`.
 *
 * @param {string} token
 * @returns {{ encHeader: string, encPayload: string, encSig: string }}
 */
export function splitCompact(token) {
  if (typeof token !== 'string') {
    throw new JwtError(ErrorCode.INVALID_TOKEN, 'JWT: expected a string token');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new JwtError(ErrorCode.INVALID_TOKEN, `JWT: expected 3 "."-separated segments, got ${parts.length}`);
  }
  const [encHeader, encPayload, encSig] = parts;
  return { encHeader, encPayload, encSig };
}
