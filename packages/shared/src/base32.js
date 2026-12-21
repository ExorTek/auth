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

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Reverse lookup: char → 5-bit value. Filled once at module load. */
const DECODE_TABLE = new Int8Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  DECODE_TABLE[ALPHABET.charCodeAt(i)] = i;
  // Case-insensitive decode for letters only — digits (`2`-`7`) at code
  // points 50-55 would collide with letter aliases via `+32`.
  if (i < 26) {
    DECODE_TABLE[ALPHABET.charCodeAt(i) + 32] = i;
  }
}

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

  // Keep `value` at ≤ 12 bits by masking after each emit — JS bitwise ops
  // are 32-bit signed, so accumulating 40+ bits into `value` would
  // silently drop the high bytes.
  let out = '';
  let bits = 0;
  let value = 0;
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(value >>> bits) & 0x1f];
      value &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    out += ALPHABET[(value << (5 - bits)) & 0x1f];
  }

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
  const out = Buffer.alloc(Math.floor((clean.length * 5) / 8));

  // Same 32-bit masking rationale as encode.
  let bits = 0;
  let value = 0;
  let written = 0;
  for (let i = 0; i < clean.length; i++) {
    const c = clean.charCodeAt(i);
    const idx = c < 128 ? DECODE_TABLE[c] : -1;
    if (idx === -1) {
      throw new Error(`invalid base32 character '${clean[i]}' at index ${i}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[written++] = (value >>> bits) & 0xff;
      value &= (1 << bits) - 1;
    }
  }
  if (strict && value !== 0) {
    throw new Error('invalid base32: non-zero trailing bits');
  }
  return out.subarray(0, written);
}
