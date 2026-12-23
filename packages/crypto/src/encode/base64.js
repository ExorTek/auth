import { CryptoError, ErrorCode } from '../errors.js';
import { assertOptionalObject, assertString } from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';
import { encode as encodeBase64, decode as decodeBase64 } from '@exortek/shared/base64';

/** Standard base64 alphabet (RFC 4648 §4), with optional `=` padding to a multiple of 4. */
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

/**
 * Encode `input` as standard base64 (RFC 4648 §4), including `=` padding.
 *
 * Strings are interpreted as UTF-8. For URL-safe output (no `+`, `/`, `=`)
 * use {@link base64url.encode} instead — that is the preferred form for
 * JWTs, cookies and HTTP headers.
 *
 * @param {string | Buffer | Uint8Array} input
 * @returns {string}       Standard base64 string, padded to a multiple of 4.
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is neither a string
 *                         nor a Buffer/Uint8Array.
 *
 * @example
 * encode('hello')                              // 'aGVsbG8='
 * encode(Buffer.from([0xff, 0x00, 0xff]))      // '/wD/'
 */
export function encode(input) {
  return encodeBase64(toBuffer(input, 'input'), { pad: true });
}

/**
 * Decode a standard base64 string into a Buffer.
 *
 * Accepts the canonical spelling only — padded to a multiple of 4, as
 * {@link encode} emits it, with zero unused bits in the last character — so
 * one byte string has one accepted spelling. Pass `{ loose: true }` for
 * third-party input: padding is then optional and the unused bits are not
 * checked, so two spellings can decode to the same bytes; never use a
 * loosely decoded string as an identity key.
 *
 * @param {string} input
 * @param {import('./hex.js').DecodeOptions} [options]
 * @returns {Buffer}
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is not a string,
 *                         or `INVALID_ENCODING` if it contains non-base64 chars or
 *                         (without `loose`) is not the canonical spelling.
 *
 * @example
 * decode('aGVsbG8=')      // Buffer('hello')
 * decode('aGVsbG8', { loose: true })  // Buffer('hello') — padding optional
 */
export function decode(input, options) {
  assertString(input, 'input');
  assertOptionalObject(options, 'options');
  if (!BASE64_RE.test(input)) {
    throw new CryptoError(
      ErrorCode.INVALID_ENCODING,
      'input is not a valid base64 string — allowed chars: A-Z a-z 0-9 + / and trailing = padding. For URL contexts use base64url.decode (- and _ instead of + and /).',
    );
  }
  const bytes = decodeBase64(input);
  if (options?.loose !== true && bytes.toString('base64') !== input) {
    throw new CryptoError(
      ErrorCode.INVALID_ENCODING,
      'input is not canonical base64 — it must be padded with = to a multiple of 4 and its last character must carry no stray bits. Pass { loose: true } for third-party input.',
    );
  }
  return bytes;
}
