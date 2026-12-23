import { isBoolean, isUndefined } from '@exortek/shared/predicates';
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
 * Override per call with `verify(pw, hash, { limits })`. `hash()` applies
 * the same ceilings, so pass the same `limits` to both to go higher.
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
 * @param {string} [path]   Option path used in error messages.
 * @returns {Readonly<Required<VerifyLimits>>}
 */
export function resolveVerifyLimits(limits, path = 'verify.options.limits') {
  if (limits === undefined) {
    return DEFAULT_VERIFY_LIMITS;
  }
  if (limits === null || typeof limits !== 'object' || Array.isArray(limits)) {
    throw invalidArgument(`${path} must be an object`);
  }
  // Built key by key: an `undefined` value (a limit read from unset
  // configuration) keeps the default instead of removing the ceiling.
  /** @type {Required<VerifyLimits>} */
  const out = { ...DEFAULT_VERIFY_LIMITS };
  for (const [key, value] of Object.entries(limits)) {
    if (!Object.hasOwn(DEFAULT_VERIFY_LIMITS, key)) {
      throw invalidArgument(`${path}.${key} is not a known limit`);
    }
    if (value === undefined) {
      continue;
    }
    if (!(Number.isSafeInteger(value) && value > 0)) {
      throw invalidArgument(`${path}.${key} must be a positive integer; got ${value}`);
    }
    out[/** @type {keyof VerifyLimits} */ (key)] = value;
  }
  return Object.freeze(out);
}

// COST CHECKS
//
// One predicate per algorithm, shared by hash() (which throws) and verify()
// (which returns false) so the two can never disagree. Each returns `null`
// when the cost is acceptable.

/**
 * @typedef {object} CostViolation
 * @property {string} cost            What exceeded its ceiling, e.g. `iterations`.
 * @property {number} actual
 * @property {number} max
 * @property {keyof VerifyLimits} [limit]   Absent for fixed ceilings that `limits` cannot raise.
 */

// Fixed upper bound for scrypt's r and p, independent of `limits`.
const MAX_SCRYPT_BLOCK_OR_LANES = 32;

/**
 * @param {string} cost
 * @param {number} actual
 * @param {number} max
 * @param {keyof VerifyLimits} [limit]
 * @returns {CostViolation | null}
 */
function over(cost, actual, max, limit) {
  // A ceiling that is not a finite number is a bug upstream: refuse rather
  // than compare against it (`x > undefined` is always false).
  return !Number.isFinite(max) || !(actual <= max) ? { cost, actual, max, limit } : null;
}

/**
 * @param {{ N: number, r: number, p: number }} params
 * @param {Readonly<Required<VerifyLimits>>} limits
 */
export function scryptViolation({ N, r, p }, limits) {
  return (
    over('r', r, MAX_SCRYPT_BLOCK_OR_LANES) ??
    over('p', p, MAX_SCRYPT_BLOCK_OR_LANES) ??
    over('128*N*r', 128 * N * r, limits.scryptMemoryBytes, 'scryptMemoryBytes') ??
    over('p', p, limits.scryptParallelism, 'scryptParallelism')
  );
}

/**
 * @param {{ hash: 'sha256' | 'sha512', iterations: number }} params
 * @param {Readonly<Required<VerifyLimits>>} limits
 */
export function pbkdf2Violation({ hash, iterations }, limits) {
  const limit = hash === 'sha256' ? 'pbkdf2Sha256Iterations' : 'pbkdf2Sha512Iterations';
  return over('iterations', iterations, limits[limit], limit);
}

/**
 * @param {{ memoryCost: number, timeCost: number, parallelism: number }} params
 * @param {Readonly<Required<VerifyLimits>>} limits
 */
export function argon2Violation({ memoryCost, timeCost, parallelism }, limits) {
  return (
    over('memoryCost', memoryCost, limits.argon2MemoryKiB, 'argon2MemoryKiB') ??
    over('timeCost', timeCost, limits.argon2Passes, 'argon2Passes') ??
    over('parallelism', parallelism, limits.argon2Parallelism, 'argon2Parallelism')
  );
}

/**
 * @param {{ rounds: number }} params
 * @param {Readonly<Required<VerifyLimits>>} limits
 */
export function bcryptViolation({ rounds }, limits) {
  return over('rounds', rounds, limits.bcryptRounds, 'bcryptRounds');
}

/**
 * Turn a violation into the INVALID_ARGUMENT that hash() throws.
 *
 * @param {CostViolation | null} violation
 * @param {'scrypt' | 'pbkdf2' | 'argon2' | 'bcrypt'} algorithm
 */
export function assertCost(violation, algorithm) {
  if (!violation) {
    return;
  }
  const { cost, actual, max, limit } = violation;
  const subject = cost.includes('*') ? `${algorithm}.options: ${cost}` : `${algorithm}.options.${cost}`;
  const advice = limit
    ? ` (limits.${limit}), so verify() would reject the hash; raise it with ${algorithm}.options.limits and pass the same limits to verify()`
    : ', the most verify() accepts';
  throw invalidArgument(`${subject}=${actual} exceeds ${max}${advice}`);
}

// FLOORS
//
// The lowest cost hash() mints without `allowWeakParams: true`. A parameter
// object read from configuration with a wrong unit (`iterations: 600` meant
// as thousands, `memoryCost` in MiB instead of KiB) would otherwise mint
// hashes far below any guidance without a sign. Verify has no floors: old
// weak hashes keep working and `needsRehash` flags them.

export const HASH_FLOORS = Object.freeze({
  pbkdf2Sha256Iterations: 100_000,
  pbkdf2Sha512Iterations: 50_000,
  scryptN: 1 << 14,
  scryptMemoryBytes: 16 * 1024 * 1024,
  argon2MemoryKiB: 7 * 1024,
  argon2Passes: 1,
  bcryptRounds: 10,
  saltBytes: 16,
});

/**
 * @typedef {object} CostShortfall
 * @property {string} cost
 * @property {number} actual
 * @property {number} min
 */

/**
 * @param {string} cost
 * @param {number} actual
 * @param {number} min
 * @returns {CostShortfall | null}
 */
function under(cost, actual, min) {
  return actual < min ? { cost, actual, min } : null;
}

/** @param {number} saltLength */
export function saltShortfall(saltLength) {
  return under('saltLength', saltLength, HASH_FLOORS.saltBytes);
}

/** @param {{ hash: 'sha256' | 'sha512', iterations: number }} params */
export function pbkdf2Shortfall({ hash, iterations }) {
  return under(
    'iterations',
    iterations,
    hash === 'sha256' ? HASH_FLOORS.pbkdf2Sha256Iterations : HASH_FLOORS.pbkdf2Sha512Iterations,
  );
}

/** @param {{ N: number, r: number }} params */
export function scryptShortfall({ N, r }) {
  return under('N', N, HASH_FLOORS.scryptN) ?? under('128*N*r', 128 * N * r, HASH_FLOORS.scryptMemoryBytes);
}

/** @param {{ memoryCost: number, timeCost: number }} params */
export function argon2Shortfall({ memoryCost, timeCost }) {
  return (
    under('memoryCost', memoryCost, HASH_FLOORS.argon2MemoryKiB) ??
    under('timeCost', timeCost, HASH_FLOORS.argon2Passes)
  );
}

/** @param {{ rounds: number }} params */
export function bcryptShortfall({ rounds }) {
  return under('rounds', rounds, HASH_FLOORS.bcryptRounds);
}

/**
 * Throw INVALID_ARGUMENT for the first parameter below its floor, unless
 * the caller opted out with `allowWeakParams: true` (tests, KAT vectors).
 *
 * @param {Array<CostShortfall | null>} shortfalls
 * @param {'scrypt' | 'pbkdf2' | 'argon2' | 'bcrypt'} algorithm
 * @param {unknown} allowWeakParams
 */
export function assertFloors(shortfalls, algorithm, allowWeakParams) {
  if (!isUndefined(allowWeakParams) && !isBoolean(allowWeakParams)) {
    throw invalidArgument(`${algorithm}.options.allowWeakParams must be a boolean`);
  }
  if (allowWeakParams) {
    return;
  }
  const shortfall = shortfalls.find(Boolean);
  if (!shortfall) {
    return;
  }
  const { cost, actual, min } = shortfall;
  const subject = cost.includes('*') ? `${algorithm}.options: ${cost}` : `${algorithm}.options.${cost}`;
  throw invalidArgument(
    `${subject}=${actual} is below the floor of ${min}; such a hash is far below current guidance. ` +
      'Check the unit of the value, or pass allowWeakParams: true (tests only).',
  );
}
