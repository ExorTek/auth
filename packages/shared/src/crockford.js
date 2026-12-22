/**
 * Crockford Base32 codec — RFC 4648-style but with the four look-alike
 * glyphs `I`, `L`, `O`, `U` dropped for human legibility. Uppercase on
 * encode, case-insensitive on decode with Crockford check aliases:
 * `I` / `L` decode as `1`, `O` decodes as `0`. The four uppercase check
 * symbols (`*`, `~`, `$`, `=`) that some tooling appends are **not**
 * supported.
 *
 * Consumers (crypto public codec, otp backup codes, jwt polymorphic
 * encoding) all reach for the same alphabet + encode loop; this file
 * is the single implementation. Errors here are plain `Error` /
 * `TypeError`; each consumer wraps them into its own typed error at
 * the surface boundary.
 */

import { buildDecodeTable, decode5, encode5 } from './base32-core.js';

export const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/**
 * {@link ALPHABET} without `0` and `1`, so none of `0 O 1 I L U` is ever
 * printed. 30 characters, for codes and passwords a person reads and
 * types back. Not a base32 alphabet: do not use it with the codec.
 */
export const UNAMBIGUOUS = '23456789ABCDEFGHJKMNPQRSTVWXYZ';

// Built by a pure call so bundles that import only an alphabet constant
// (password's generate) can drop the table.
// Crockford check aliases: I / L → 1, O → 0 (case-insensitive).
const DECODE_TABLE = /* @__PURE__ */ buildDecodeTable(ALPHABET, { I: '1', i: '1', L: '1', l: '1', O: '0', o: '0' });

/**
 * Encode bytes as a Crockford base32 string.
 *
 * @param {Buffer | Uint8Array} bytes
 * @returns {string}
 * @throws {TypeError} if `bytes` is not a Buffer or Uint8Array.
 */
export function encode(bytes) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('encode: input must be a Buffer or Uint8Array.');
  }
  return encode5(bytes, ALPHABET);
}

/**
 * Decode a Crockford base32 string into a Buffer.
 *
 * Case-insensitive. `I` / `L` → `1`, `O` → `0`. Any other non-alphabet
 * character throws.
 *
 * @param {string} input
 * @returns {Buffer}
 * @throws {TypeError} if `input` is not a string.
 * @throws {Error}     if `input` contains a character outside the alphabet.
 */
export function decode(input) {
  if (typeof input !== 'string') {
    throw new TypeError('decode: input must be a string.');
  }
  return decode5(
    input,
    DECODE_TABLE,
    (ch, i) =>
      `input contains a non-Crockford character '${ch}' at index ${i}. Crockford base32 alphabet is 0-9 A-Z minus I L O U (case-insensitive); I/L decode as 1, O decodes as 0.`,
  ).bytes;
}
