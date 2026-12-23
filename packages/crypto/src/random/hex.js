import crypto from 'node:crypto';
import { assertNonNegativeInt } from '../internal/guards.js';

/**
 * Hex-encoded random string.
 *
 * Generates `size` random bytes and returns them as a lowercase hex string of
 * length `size * 2`. An invalid `size` raises
 * `CryptoError(INVALID_ARGUMENT)` naming this function.
 *
 * @param {number} size  Number of random bytes to produce. Must be a non-negative integer.
 * @returns {string}     Lowercase hex string of length `size * 2`.
 * @throws {CryptoError} With code `INVALID_ARGUMENT` if `size` is not a non-negative integer.
 *
 * @example
 * hex(16) // 'a3f9b2c1...' — 32-char hex, e.g. a session id or CSRF token
 */
export function hex(size) {
  assertNonNegativeInt(size, 'hex size');
  return crypto.randomBytes(size).toString('hex');
}
