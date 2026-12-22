import { invalidArgument } from './guards.js';

/**
 * Bounds shared by every verify path for values read back from a stored
 * hash string, which may have been tampered with.
 */

// Real digests are 16–64 bytes; anything else is malformed — and a huge
// length makes PBKDF2 / scrypt / Argon2 produce (and pay for) that many
// output bytes.
const MIN_HASH_BYTES = 16;
const MAX_HASH_BYTES = 64;

/**
 * @param {number} length
 * @returns {boolean}
 */
function isSaneByteLength(length) {
  return length >= MIN_HASH_BYTES && length <= MAX_HASH_BYTES;
}

/**
 * @param {Uint8Array} hash
 * @returns {boolean}
 */
export function isSaneHashLength(hash) {
  return isSaneByteLength(hash.length);
}

/**
 * The hash-side twin of {@link isSaneHashLength}: refuse to mint an output
 * length that verify would never accept.
 *
 * @param {number} length
 * @param {string} name     Option path used in the error message.
 */
export function assertHashLength(length, name) {
  if (!isSaneByteLength(length)) {
    throw invalidArgument(`${name} must be between ${MIN_HASH_BYTES} and ${MAX_HASH_BYTES} bytes; got ${length}`);
  }
}

/**
 * Ceilings applied to the cost parameters of a *stored* hash before any
 * work is done. They sit at roughly 4x the `sensitive` preset: well above
 * anything this package mints, far below what a poisoned row could claim.
 * Override per call with `verify(pw, hash, { limits })`.
 *
 * @typedef {object} VerifyLimits
 * @property {number} [bcryptRounds=16]
 * @property {number} [pbkdf2Sha256Iterations=2000000]
 * @property {number} [pbkdf2Sha512Iterations=1500000]
 * @property {number} [scryptMemoryBytes=536870912]   Ceiling for `128 * N * r`.
 * @property {number} [scryptParallelism=4]
 * @property {number} [argon2MemoryKiB=262144]
 * @property {number} [argon2Passes=6]
 * @property {number} [argon2Parallelism=8]
 */

/** @type {Readonly<Required<VerifyLimits>>} */
export const DEFAULT_VERIFY_LIMITS = Object.freeze({
  bcryptRounds: 16,
  pbkdf2Sha256Iterations: 2_000_000,
  pbkdf2Sha512Iterations: 1_500_000,
  scryptMemoryBytes: 512 * 1024 * 1024,
  scryptParallelism: 4,
  argon2MemoryKiB: 256 * 1024,
  argon2Passes: 6,
  argon2Parallelism: 8,
});

/**
 * Merge caller-supplied limits over the defaults, validating every value.
 *
 * @param {VerifyLimits} [limits]
 * @returns {Readonly<Required<VerifyLimits>>}
 */
export function resolveVerifyLimits(limits) {
  if (limits === undefined) {
    return DEFAULT_VERIFY_LIMITS;
  }
  if (limits === null || typeof limits !== 'object' || Array.isArray(limits)) {
    throw invalidArgument('verify.options.limits must be an object');
  }
  for (const [key, value] of Object.entries(limits)) {
    if (!(key in DEFAULT_VERIFY_LIMITS)) {
      throw invalidArgument(`verify.options.limits.${key} is not a known limit`);
    }
    if (value !== undefined && !(Number.isSafeInteger(value) && value > 0)) {
      throw invalidArgument(`verify.options.limits.${key} must be a positive integer; got ${value}`);
    }
  }
  return { ...DEFAULT_VERIFY_LIMITS, ...limits };
}
