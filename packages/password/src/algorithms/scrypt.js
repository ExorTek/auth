import { randomBytes, scrypt as scryptCb } from 'node:crypto';
import { promisify } from 'node:util';
import { isPowerOfTwo, scryptMaxmem } from '@exortek/shared/kdf-params';
import { assertPositiveInt, invalidArgument } from '../internal/guards.js';
import { assertNormalizeOption, normalizePassword } from '../internal/normalize.js';
import { assertLimiterOption, runLimited } from '../internal/run-limited.js';
import { parseHash, serialiseHash } from '../phc.js';
import { verifyScryptRecord } from '../internal/verify-record.js';
import {
  assertCost,
  assertFloors,
  assertHashLength,
  resolveVerifyLimits,
  saltShortfall,
  scryptShortfall,
  scryptViolation,
} from '../internal/limits.js';

// The cast picks the overload with options; `promisify` types only the last one without.
const scryptAsync =
  /** @type {(password: import('node:crypto').BinaryLike, salt: import('node:crypto').BinaryLike, keylen: number, options: import('node:crypto').ScryptOptions) => Promise<Buffer>} */ (
    promisify(scryptCb)
  );

// OWASP Password Storage Cheat Sheet (2024): scrypt with N=2^17, r=8, p=1.
// N is the CPU/memory cost — 2^17 = 131,072 iterations. The
// corresponding memory footprint is ~128 MiB × p bytes; be aware of this
// on tiny containers.
const DEFAULTS = Object.freeze({
  N: 1 << 17,
  r: 8,
  p: 1,
  keyLength: 32,
  saltLength: 16,
});

// scrypt PHC parameters: $scrypt$ln=<log2N>,r=<r>,p=<p>$<salt>$<hash>
// The `ln` field is log2 of N — canonical way to express the cost so it
// fits into a single small integer.

/**
 * @typedef {object} ScryptHashOptions
 * @property {number} [N=131072]        CPU / memory cost — must be a power of two.
 * @property {number} [r=8]             Block size — RFC 7914 fixes this at 8 for
 *                                       memory-hardness; do not change without a reason.
 * @property {number} [p=1]             Parallelism.
 * @property {number} [keyLength=32]    Output length in bytes, 16–64. 32 covers a
 *                                       full 256-bit derived key.
 * @property {number} [saltLength=16]   Random salt length in bytes. 16 bytes = 128 bits;
 *                                       the RFC 7914 recommended minimum.
 * @property {boolean} [allowWeakParams=false]
 *   Mint below the floors hash() enforces (PBKDF2 100,000 / 50,000 iterations,
 *   scrypt N ≥ 2^14 and 16 MiB, argon2 7168 KiB, bcrypt 10 rounds, 16-byte
 *   salt). For tests and KAT vectors only.
 * @property {Buffer} [salt]            Pre-generated salt. Almost always omitted —
 *                                       pass one only for reproducible tests / KAT vectors.
 * @property {number} [maxmem]          Optional cap on peak memory in bytes. When
 *                                       omitted Node scales it to `128 * N * r + 32MB`.
 * @property {import('../internal/limits.js').VerifyLimits} [limits]
 *                                      Ceilings the cost must stay within (same shape as
 *                                      verify's); pass the same ones to verify().
 * @property {import('../internal/run-limited.js').LimiterOption} [limiter]
 *                                      Concurrency cap (see `createLimiter`); default: the shared
 *                                      limiter, `false` runs the call directly.
 * @property {import('../internal/normalize.js').NormalizeForm} [normalize='NFKC']
 *   Unicode normalisation applied before hashing: `'NFC'` for SP 800-63B-4
 *   §3.1.1.2, `false` to hash the password as received. Pass the same value
 *   to verify(): a hash only verifies under the form it was minted with.
 */

/**
 * @typedef {object} ScryptVerifyOptions
 * @property {number} [maxmem]          Same as {@link ScryptHashOptions.maxmem}.
 * @property {import('../internal/limits.js').VerifyLimits} [limits]
 *                                      Ceilings for the stored hash's cost parameters.
 * @property {import('../internal/run-limited.js').LimiterOption} [limiter]
 *                                      Concurrency cap (see `createLimiter`); default: the shared
 *                                      limiter, `false` runs the call directly.
 * @property {import('../internal/normalize.js').NormalizeForm} [normalize='NFKC']
 *                                      The form the hash was minted with (see hash()).
 */

/**
 * @typedef {object} ScryptRehashCheck
 * @property {number} [N]               Target CPU cost.
 * @property {number} [r]               Target block size.
 * @property {number} [p]               Target parallelism.
 * @property {number} [keyLength]       Target derived-key length.
 */

/**
 * Immutable defaults used when the caller omits {@link ScryptHashOptions}
 * fields. Exposed so `presets.js` and `needsRehash` can compare against
 * the current recommendation without duplicating constants.
 */
export const scryptDefaults = DEFAULTS;

/**
 * Hash a password with scrypt (RFC 7914) using OWASP-2024 defaults. Emits
 * a self-describing PHC string that {@link verify} can consume without
 * being told which algorithm was used.
 *
 *   $scrypt$ln=17,r=8,p=1$<b64-salt>$<b64-hash>
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {ScryptHashOptions} [options]
 * @returns {Promise<string>}   PHC-formatted hash.
 */
export async function hash(password, options = {}) {
  assertLimiterOption(options.limiter, 'scrypt.options.limiter');
  assertNormalizeOption(options.normalize, 'scrypt.options.normalize');
  const N = options.N ?? DEFAULTS.N;
  const r = options.r ?? DEFAULTS.r;
  const p = options.p ?? DEFAULTS.p;
  const keyLength = options.keyLength ?? DEFAULTS.keyLength;
  const saltLength = options.saltLength ?? DEFAULTS.saltLength;
  assertN(N);
  assertPositiveInt(r, 'scrypt.options.r');
  assertPositiveInt(p, 'scrypt.options.p');
  assertPositiveInt(keyLength, 'scrypt.options.keyLength');
  assertHashLength(keyLength, 'scrypt.options.keyLength');
  assertPositiveInt(saltLength, 'scrypt.options.saltLength');
  assertCost(scryptViolation({ N, r, p }, resolveVerifyLimits(options.limits, 'scrypt.options.limits')), 'scrypt');
  assertFloors(
    [scryptShortfall({ N, r }), saltShortfall(options.salt ? options.salt.length : saltLength)],
    'scrypt',
    options.allowWeakParams,
  );

  const pwBytes = normalizePassword(password, { normalize: options.normalize });
  const salt = options.salt ?? randomBytes(saltLength);
  const maxmem = options.maxmem ?? scryptMaxmem(N, r);
  const derived = await runLimited(options.limiter, 'kdf', () =>
    scryptAsync(pwBytes, salt, keyLength, { N, r, p, maxmem }),
  );
  return serialiseHash({
    algorithm: 'scrypt',
    params: { ln: Math.log2(N), r, p },
    salt,
    hash: derived,
  });
}

/**
 * Verify a candidate password against a scrypt PHC hash in constant
 * time. Returns `false` on any mismatch — including malformed hashes
 * and wrong algorithms — so callers can safely feed arbitrary stored
 * values without a try/catch.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} phcHash        The scrypt PHC string returned by {@link hash}.
 * @param {ScryptVerifyOptions} [options]
 * @returns {Promise<boolean>}
 */
export async function verify(password, phcHash, options = {}) {
  assertLimiterOption(options.limiter, 'scrypt.verify.options.limiter');
  assertNormalizeOption(options.normalize, 'scrypt.verify.options.normalize');
  const record = parseHash(phcHash);
  return record ? (await verifyScryptRecord(password, record, options)).valid : false;
}

/**
 * Report whether a stored scrypt hash's parameters are weaker than the
 * target — a signal to rehash on the next successful login.
 *
 *   if (await scrypt.verify(pw, stored)) {
 *     if (scrypt.needsRehash(stored)) {
 *       await db.users.update(id, { pw_hash: await scrypt.hash(pw) })
 *     }
 *   }
 *
 * @param {string} phcHash
 * @param {ScryptRehashCheck} [target]
 * @returns {boolean}
 */
export function needsRehash(phcHash, target = {}) {
  const record = parseHash(phcHash);
  if (!record || record.algorithm !== 'scrypt') {
    return true;
  }
  const wantN = target.N ?? DEFAULTS.N;
  const wantR = target.r ?? DEFAULTS.r;
  const wantP = target.p ?? DEFAULTS.p;
  const wantKeyLength = target.keyLength ?? DEFAULTS.keyLength;
  const gotN = 1 << Number(record.params.ln);
  const gotR = Number(record.params.r);
  const gotP = Number(record.params.p);
  const gotKeyLength = record.hash ? record.hash.length : 0;
  return gotN < wantN || gotR < wantR || gotP < wantP || gotKeyLength < wantKeyLength;
}

/** @param {number} N */
function assertN(N) {
  if (!isPowerOfTwo(N) || N < 2) {
    throw invalidArgument(
      `scrypt.options.N must be a power of two ≥ 2; got ${N}. Typical values: 2^15 (32768) for interactive, 2^17 (131072) for OWASP-2024 default, 2^20 (1048576) for sensitive keys.`,
    );
  }
  if (N > 1 << 24) {
    throw invalidArgument(
      `scrypt.options.N=${N} would require multi-gigabyte allocations. If you truly need this, raise the maxmem option and revisit whether a hash is the right primitive here.`,
    );
  }
}
