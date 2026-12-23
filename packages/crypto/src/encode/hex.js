import { CryptoError, ErrorCode } from '../errors.js';
import { assertOptionalObject, assertString } from '../internal/guards.js';
import { toBuffer } from '../internal/bytes.js';

/** Lower-case hex, the only spelling {@link encode} emits. Length must be even. */
const HEX_RE = /^(?:[0-9a-f]{2})*$/;
/** Hex digits in either case — accepted with `{ loose: true }`. */
const LOOSE_HEX_RE = /^(?:[0-9a-fA-F]{2})*$/;

/**
 * @typedef {object} DecodeOptions
 * @property {boolean} [loose=false]  Accept spellings this library never
 *   emits (see each `decode`). Use it for third-party input only; never key a
 *   cache, deny list or dedupe table on a string decoded loosely.
 */

/**
 * Encode `input` as a lowercase hex string.
 *
 * Strings are interpreted as UTF-8. Buffers are encoded byte-by-byte.
 *
 * @param {string | Buffer | Uint8Array} input
 * @returns {string}       Lowercase hex string, length = `input` byte length × 2.
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is neither a string
 *                         nor a Buffer/Uint8Array.
 *
 * @example
 * encode('hello')                              // '68656c6c6f'
 * encode(Buffer.from([0xde, 0xad, 0xbe, 0xef]))  // 'deadbeef'
 */
export function encode(input) {
  return toBuffer(input, 'input').toString('hex');
}

/**
 * Decode a hex string into a Buffer.
 *
 * Accepts lower-case hex only — the spelling {@link encode} emits — so one
 * byte string has one accepted spelling. Pass `{ loose: true }` to accept
 * upper-case and mixed-case hex from third parties. Length must be even.
 *
 * @param {string} input
 * @param {DecodeOptions} [options]
 * @returns {Buffer}
 * @throws {CryptoError}   With code `INVALID_ARGUMENT` if `input` is not a string,
 *                         or `INVALID_ENCODING` if it is malformed (odd length or
 *                         non-hex chars).
 *
 * @example
 * decode('68656c6c6f')    // Buffer('hello')
 * decode('DEADBEEF', { loose: true })  // Buffer([0xde, 0xad, 0xbe, 0xef])
 */
export function decode(input, options) {
  assertString(input, 'input');
  assertOptionalObject(options, 'options');
  const loose = options?.loose === true;
  if (!(loose ? LOOSE_HEX_RE : HEX_RE).test(input)) {
    throw new CryptoError(
      ErrorCode.INVALID_ENCODING,
      loose
        ? 'input is not a valid hex string — allowed chars: 0-9, a-f, A-F. Length must be even (each byte encodes to two chars).'
        : 'input is not canonical hex — allowed chars: 0-9, a-f (lower case). Length must be even (each byte encodes to two chars). Pass { loose: true } for upper-case input from a third party.',
    );
  }
  return Buffer.from(input, 'hex');
}
