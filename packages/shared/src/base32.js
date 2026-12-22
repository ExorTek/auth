/**
 * RFC 4648 §6 Base32 codec (uppercase A-Z 2-7 alphabet).
 *
 * The interop format for TOTP / HOTP secret sharing (Google
 * Authenticator, Authy) — MFA setup QR codes carry the shared secret
 * in this exact encoding. Decode is case-insensitive and tolerates
 * optional `=` padding; encode is uppercase and unpadded unless the
 * `padding` option is set.
 *
 * Throws plain `Error` / `TypeError` on malformed input. Callers that
 * need typed errors wrap the call at their surface boundary.
 */

import { buildDecodeTable, decode5, encode5 } from './base32-core.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// Built by a pure call so bundles that only encode can drop the table.
const DECODE_TABLE = /* @__PURE__ */ buildDecodeTable(ALPHABET);

/**
 * Encode bytes as an RFC 4648 §6 Base32 string (uppercase).
 *
 * @param {Buffer | Uint8Array} bytes
 * @param {{ padding?: boolean }} [options]  `padding: true` aligns the
 *   output to a multiple of 8 chars with `=` (RFC-strict form).
 * @returns {string}
 * @throws {TypeError} if `bytes` is not a Buffer or Uint8Array.
 */
export function encode(bytes, options) {
  if (bytes == null || (!Buffer.isBuffer(bytes) && !(bytes instanceof Uint8Array))) {
    throw new TypeError('base32.encode: expected Buffer or Uint8Array');
  }
  const padding = options?.padding ?? false;

  let out = encode5(bytes, ALPHABET);

  if (padding) {
    while (out.length % 8 !== 0) {
      out += '=';
    }
  }
  return out;
}

/**
 * Decode a Base32 string into a Buffer. Accepts uppercase, lowercase
 * and mixed-case input; `=` padding is optional.
 *
 * With `{ strict: true }` the input must also be canonical: a length that
 * cannot come from encoding whole bytes (1, 3 or 6 mod 8 characters) and
 * non-zero trailing bits are refused, so exactly one string maps to a key.
 *
 * @param {string} input
 * @param {{ strict?: boolean }} [options]
 * @returns {Buffer}
 * @throws {TypeError} if `input` is not a string.
 * @throws {Error}     on characters outside the Base32 alphabet.
 */
export function decode(input, options = {}) {
  if (typeof input !== 'string') {
    throw new TypeError('base32.decode: expected a string');
  }
  // Strip trailing '=' padding with a linear scan. `input.replace(/=+$/, '')`
  // is O(n^2) on hostile input like `"=".repeat(n) + "x"` (the engine retries
  // the `=+$` match at every position) — a real DoS since decode() takes
  // attacker-controlled strings.
  let padEnd = input.length;
  while (padEnd > 0 && input.charCodeAt(padEnd - 1) === 0x3d /* '=' */) {
    padEnd -= 1;
  }
  const clean = padEnd === input.length ? input : input.slice(0, padEnd);
  const strict = options.strict === true;
  if (strict) {
    const rem = clean.length % 8;
    if (rem === 1 || rem === 3 || rem === 6) {
      throw new Error('invalid base32 length');
    }
  }
  const { bytes, rest } = decode5(clean, DECODE_TABLE, (ch, i) => `invalid base32 character '${ch}' at index ${i}`);
  if (strict && rest !== 0) {
    throw new Error('invalid base32: non-zero trailing bits');
  }
  return bytes;
}
