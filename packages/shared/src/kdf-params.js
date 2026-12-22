/**
 * Password-KDF parameters shared by `@exortek/crypto` and `@exortek/password`.
 */

/**
 * PBKDF2 iteration counts per digest (OWASP Password Storage Cheat Sheet).
 * OWASP publishes figures for SHA-256 and SHA-512 only. SHA-384 takes the
 * SHA-256 figure, the higher of the two, which is also what
 * `encryptWithPassphrase` has always defaulted to.
 */
export const PBKDF2_OWASP_ITERATIONS = Object.freeze({
  sha256: 600_000,
  sha384: 600_000,
  sha512: 210_000,
});

/**
 * @param {unknown} n
 * @returns {boolean}
 */
export function isPowerOfTwo(n) {
  return typeof n === 'number' && n >= 1 && Number.isInteger(Math.log2(n));
}

/**
 * `maxmem` for a scrypt call. Node's 32 MiB default is too small past N=2^14.
 * `128 * N * r` is the working set (RFC 7914 §5); 16 MiB is scratch slack.
 *
 * @param {number} N
 * @param {number} r
 * @returns {number} bytes
 */
export function scryptMaxmem(N, r) {
  return 128 * N * r + 16 * 1024 * 1024;
}
