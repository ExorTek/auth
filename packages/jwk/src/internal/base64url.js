/**
 * `base64url` codec — RFC 4648 §5, bound to `JwkError`. JWK members that
 * carry raw bytes (`x`, `y`, `d`, `n`, `e`, `k`, the RSA CRT parameters)
 * are unpadded base64url; the shared decoder's strict roundtrip check
 * turns malformed input into an error here rather than a wrong-length
 * buffer later.
 */

import { bindBase64url } from '@exortek/shared/base64url';
import { JwkError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

export const { encode, decode } = bindBase64url({
  onEncodeError: err => invalidArgument(err.message, { cause: err }),
  onDecodeError: err => new JwkError(ErrorCode.INVALID_FORMAT, err.message, { cause: err }),
});

/**
 * Assert that `text` is a well-formed unpadded base64url string and
 * (optionally) decodes to exactly `expectedBytes` bytes. Errors mention
 * the JWK member name to make validation output actionable.
 *
 * @param {string} text
 * @param {string} memberName which JWK member the value came from
 * @param {number} [expectedBytes]
 * @returns {Buffer}
 */
export function decodeMember(text, memberName, expectedBytes) {
  let buf;
  try {
    buf = decode(text);
  } catch (err) {
    throw new JwkError(ErrorCode.INVALID_JWK, `${memberName}: ${err instanceof Error ? err.message : String(err)}`, {
      cause: err,
    });
  }
  if (expectedBytes != null && buf.length !== expectedBytes) {
    throw new JwkError(
      ErrorCode.INVALID_JWK,
      `${memberName}: expected ${expectedBytes} bytes after base64url decode, got ${buf.length}`,
    );
  }
  return buf;
}
