import crypto from 'node:crypto';
import { encode } from '../encode/crockford.js';
import { assertNonNegativeInt } from '../internal/guards.js';

/**
 * Crockford base32 random string.
 *
 * Generates `size` random bytes and encodes them with `encode.crockford`, so
 * `encode.crockford.decode(crockford(n))` always returns exactly `n` bytes.
 * The alphabet omits `I`, `L`, `O`, `U` to avoid look-alike confusion and
 * accidental profanity. The output is URL-safe and case-insensitive on read.
 *
 * Output length is `ceil(size * 8 / 5)` characters: 16 bytes → 26 chars,
 * 10 bytes → 16 chars. When `size * 8` is not a multiple of 5, the final
 * character carries zero padding bits, as in `encode.crockford`. For a ULID
 * use {@link ulid} instead.
 *
 * @param {number} size  Number of random bytes of entropy. Must be a non-negative integer.
 * @returns {string}     Uppercase Crockford base32 string.
 * @throws {CryptoError} With code `INVALID_ARGUMENT` if `size` is not a non-negative integer.
 *
 * @example
 * crockford(10)  // 16 chars, 80 bits of entropy
 * crockford(16)  // 26-char string, 128 bits of entropy
 */
export function crockford(size) {
  assertNonNegativeInt(size, 'crockford size');
  return encode(crypto.randomBytes(size));
}
