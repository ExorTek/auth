import { CryptoError, ErrorCode } from '../errors.js';
import { assertOptionalObject, assertString } from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';
import { decode as decodeUnpadded } from '@exortek/shared/base64url';

/**
 * Encode `input` as base64url (RFC 4648 §5): URL-safe alphabet, no `=` padding.
 *
 * Strings are interpreted as UTF-8. Buffers are encoded directly.
 *
 * @param {string | Buffer | Uint8Array} input
 * @returns {string}       URL-safe base64 string with no `=` padding.
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is neither a string
 *                         nor a Buffer/Uint8Array.
 *
 * @example
 * encode('hello')                              // 'aGVsbG8'
 * encode(Buffer.from([0xff, 0x00, 0xff]))      // '_wD_'
 */
export function encode(input) {
  return toBuffer(input, 'input').toString('base64url');
}

/**
 * Decode a base64url string into a Buffer.
 *
 * Accepts the canonical spelling only — unpadded, as {@link encode} emits it,
 * with a final character whose unused bits are zero — so one byte string has
 * one accepted spelling. Pass `{ loose: true }` to also accept `=` padding
 * (exactly the count the length calls for) from third parties. `+` / `/` are
 * never allowed (use {@link base64.decode} for standard base64).
 *
 * @param {string} input
 * @param {import('./hex.js').DecodeOptions} [options]
 * @returns {Buffer}
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is not a string,
 *                         or `INVALID_ENCODING` for non-base64url chars, wrong padding or a non-canonical
 *                         final character.
 *
 * @example
 * decode('aGVsbG8')     // Buffer('hello')
 * decode('_wD_')        // Buffer([0xff, 0x00, 0xff])
 * decode('QQ==', { loose: true })  // Buffer('A')
 */
export function decode(input, options) {
  assertString(input, 'input');
  assertOptionalObject(options, 'options');
  // At most two `=` are padding; a third stays and fails the alphabet check.
  let end = input.length;
  if (options?.loose === true) {
    while (end > 0 && input.length - end < 2 && input[end - 1] === '=') {
      end--;
    }
  }
  if (end < input.length && input.length % 4 !== 0) {
    throw new CryptoError(ErrorCode.INVALID_ENCODING, 'input has the wrong number of = padding characters');
  }
  try {
    // Canonical check matters: Node ignores the unused low bits of the final
    // character, so 'aGVsbG8' and 'aGVsbG9' would otherwise both be "hello".
    return decodeUnpadded(input.slice(0, end));
  } catch (cause) {
    throw new CryptoError(
      ErrorCode.INVALID_ENCODING,
      'input is not a canonical base64url string — allowed chars: A-Z a-z 0-9 - _, no = padding (pass { loose: true } to accept padding from a third party). No + or / (that is standard base64; use base64.decode instead).',
      { cause },
    );
  }
}
