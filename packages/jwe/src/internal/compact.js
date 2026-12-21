import { JweError, ErrorCode } from './errors.js';

/**
 * Split a compact JWE into its five base64url segments — protected
 * header, encrypted key, IV, ciphertext, authentication tag (RFC 7516
 * §3.1 / §7.1). Shared by `decode` and `decrypt`.
 *
 * @param {string} token
 * @returns {{ encHeader: string, encKey: string, encIv: string, encCiphertext: string, encTag: string }}
 */
export function splitCompact(token) {
  if (typeof token !== 'string') {
    throw new JweError(ErrorCode.INVALID_TOKEN, 'compact JWE: expected a string token');
  }
  const parts = token.split('.');
  if (parts.length !== 5) {
    throw new JweError(ErrorCode.INVALID_TOKEN, `compact JWE: expected 5 "."-separated segments, got ${parts.length}`);
  }
  const [encHeader, encKey, encIv, encCiphertext, encTag] = parts;
  return { encHeader, encKey, encIv, encCiphertext, encTag };
}
