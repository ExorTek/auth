/**
 * 5-bit packing shared by `base32.js` (RFC 4648) and `crockford.js`. Each
 * keeps its own alphabet, padding rules and error wording.
 */

/**
 * Reverse lookup: char code → 5-bit value, `-1` when not in the alphabet.
 * Letters decode case-insensitively.
 *
 * @param {string} alphabet
 * @param {Record<string, string>} [aliases]  extra char → alphabet char
 * @returns {Int8Array}
 */
export function buildDecodeTable(alphabet, aliases = {}) {
  const table = new Int8Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i++) {
    const c = alphabet[i];
    table[alphabet.charCodeAt(i)] = i;
    // Lowercase alias for letters only. Digits share code point rows that
    // would collide with the +32 shift used for uppercase.
    if (c >= 'A' && c <= 'Z') {
      table[alphabet.charCodeAt(i) + 32] = i;
    }
  }
  for (const [alias, canonical] of Object.entries(aliases)) {
    table[alias.charCodeAt(0)] = table[canonical.charCodeAt(0)];
  }
  return table;
}

/**
 * @param {Uint8Array} bytes
 * @param {string} alphabet  32 characters
 * @returns {string}  unpadded
 */
export function encode5(bytes, alphabet) {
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
      out += alphabet[(value >>> bits) & 0x1f];
      value &= (1 << bits) - 1;
    }
  }
  if (bits > 0) {
    out += alphabet[(value << (5 - bits)) & 0x1f];
  }
  return out;
}

/**
 * @param {string} input
 * @param {Int8Array} table  from {@link buildDecodeTable}
 * @param {(char: string, index: number) => string} describeChar  error message for a rejected character
 * @returns {{ bytes: Buffer, rest: number }}  `rest` holds the trailing bits that did not fill a byte
 * @throws {Error} on a character outside the table.
 */
export function decode5(input, table, describeChar) {
  const bytes = Buffer.alloc(Math.floor((input.length * 5) / 8));

  // Same 32-bit masking rationale as encode5.
  let bits = 0;
  let value = 0;
  let written = 0;
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const v = code < 128 ? table[code] : -1;
    if (v === -1) {
      throw new Error(describeChar(input[i], i));
    }
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes[written++] = (value >>> bits) & 0xff;
      value &= (1 << bits) - 1;
    }
  }
  return { bytes, rest: value };
}
