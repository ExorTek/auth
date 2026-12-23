import { pbkdf2 as pbkdf2Cb, scrypt as scryptCb } from 'node:crypto';
import { promisify } from 'node:util';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { isBuffer } from '@exortek/shared/predicates';
import { scryptMaxmem } from '@exortek/shared/kdf-params';
import { normalizePassword } from './normalize.js';
import { BCRYPT_MAX_INPUT_BYTES, preparePasswordForBcrypt } from './bcrypt-input.js';
import { loadArgon2, loadBcrypt } from './peer.js';
import {
  argon2Violation,
  bcryptViolation,
  isSaneHashLength,
  pbkdf2Violation,
  resolveVerifyLimits,
  scryptViolation,
} from './limits.js';

/**
 * Verify cores, one per algorithm, that take an already parsed record.
 *
 * The public `verify` of each algorithm module parses the string and calls
 * its core; the cross-algorithm `verify` / `constantTimeVerify` parse once
 * and route the record here, so a stored hash is parsed once per call.
 *
 * Each core reports *why* it returned before running the KDF: `refused`
 * is `'limits'` when a cost parameter is above the active ceiling
 * (`limit` names it) and `'malformed'` when the record parsed but cannot
 * be checked. A wrong password, or a candidate that cannot be hashed at
 * all, is a plain `{ valid: false }`.
 */

/**
 * @typedef {import('../phc.js').ParsedHash} ParsedHash
 * @typedef {import('./limits.js').VerifyLimits} VerifyLimits
 */

/**
 * @typedef {object} VerifyOutcome
 * @property {boolean} valid
 * @property {'limits' | 'malformed'} [refused]
 * @property {string} [limit]           With `refused: 'limits'`: the limit (or fixed bound) exceeded.
 * @property {boolean} [needsRehash]    bcrypt only: matched a mode other than the preferred one.
 */

/**
 * @typedef {object} CoreOptions
 * @property {VerifyLimits} [limits]
 * @property {number} [maxmem]          scrypt only.
 * @property {any} [mode]               bcrypt only.
 */

/** @type {VerifyOutcome} */
const MISS = Object.freeze({ valid: false });
/** @type {VerifyOutcome} */
const MALFORMED = Object.freeze({ valid: false, refused: 'malformed' });

/**
 * @param {import('./limits.js').CostViolation} violation
 * @returns {VerifyOutcome}
 */
function overLimit(violation) {
  return { valid: false, refused: 'limits', limit: violation.limit ?? violation.cost };
}

// The cast picks the overload with options; `promisify` types only the last one without.
const scryptAsync =
  /** @type {(password: import('node:crypto').BinaryLike, salt: import('node:crypto').BinaryLike, keylen: number, options: import('node:crypto').ScryptOptions) => Promise<Buffer>} */ (
    promisify(scryptCb)
  );
const pbkdf2Async = promisify(pbkdf2Cb);

/**
 * @param {string | Buffer | Uint8Array} password
 * @returns {Buffer | null}
 */
function tryNormalize(password) {
  try {
    return normalizePassword(password);
  } catch {
    return null;
  }
}

/**
 * @param {string | Buffer | Uint8Array} password
 * @param {ParsedHash} record
 * @param {CoreOptions} [options]
 * @returns {Promise<VerifyOutcome>}
 */
export async function verifyScryptRecord(password, record, options = {}) {
  if (record.algorithm !== 'scrypt' || !record.salt || !record.hash) {
    return MALFORMED;
  }
  const ln = Number(record.params.ln);
  const r = Number(record.params.r);
  const p = Number(record.params.p);
  // Cap `ln` to the same ceiling `hash()` enforces (log2 of `1 << 24`): a
  // poisoned row claiming `ln=31` would ask for a multi-terabyte allocation.
  if (!Number.isInteger(ln) || ln < 1 || ln > 24) {
    return MALFORMED;
  }
  if (!Number.isInteger(r) || r < 1 || !Number.isInteger(p) || p < 1) {
    return MALFORMED;
  }
  const N = 1 << ln;
  // ln=24 with r=32 is still a 64 GiB working set: bound r, p, memory and
  // lanes, and the output length (scrypt's final PBKDF2 stage scales with it).
  const violation = scryptViolation({ N, r, p }, resolveVerifyLimits(options.limits));
  if (violation) {
    return overLimit(violation);
  }
  if (!isSaneHashLength(record.hash)) {
    return MALFORMED;
  }
  const pwBytes = tryNormalize(password);
  if (!pwBytes) {
    return MISS;
  }
  let derived;
  try {
    derived = await scryptAsync(pwBytes, record.salt, record.hash.length, {
      N,
      r,
      p,
      maxmem: options.maxmem ?? scryptMaxmem(N, r),
    });
  } catch {
    // Parameters node:crypto rejects are a mismatch, not an exception.
    return MALFORMED;
  }
  return { valid: timingSafeEqual(derived, record.hash) };
}

/**
 * @param {string | Buffer | Uint8Array} password
 * @param {ParsedHash} record
 * @param {CoreOptions} [options]
 * @returns {Promise<VerifyOutcome>}
 */
export async function verifyPbkdf2Record(password, record, options = {}) {
  if ((record.algorithm !== 'pbkdf2-sha256' && record.algorithm !== 'pbkdf2-sha512') || !record.salt || !record.hash) {
    return MALFORMED;
  }
  const hashName = record.algorithm === 'pbkdf2-sha256' ? 'sha256' : 'sha512';
  const iterations = Number(record.params.i);
  if (!Number.isInteger(iterations) || iterations < 1) {
    return MALFORMED;
  }
  // A poisoned row with i=10^9 would turn every login attempt into a CPU DoS.
  const violation = pbkdf2Violation({ hash: hashName, iterations }, resolveVerifyLimits(options.limits));
  if (violation) {
    return overLimit(violation);
  }
  // Each extra output block repeats all `iterations` rounds.
  if (!isSaneHashLength(record.hash)) {
    return MALFORMED;
  }
  const pwBytes = tryNormalize(password);
  if (!pwBytes) {
    return MISS;
  }
  let derived;
  try {
    derived = await pbkdf2Async(pwBytes, record.salt, iterations, record.hash.length, hashName);
  } catch {
    return MALFORMED;
  }
  return { valid: timingSafeEqual(derived, record.hash) };
}

/**
 * @param {string | Buffer | Uint8Array} password
 * @param {ParsedHash} record
 * @param {CoreOptions} [options]
 * @returns {Promise<VerifyOutcome>}
 */
export async function verifyArgon2Record(password, record, options = {}) {
  if (!record.algorithm.startsWith('argon2') || !record.hash) {
    return MALFORMED;
  }
  // m=4194304 (4 GiB) or t=1000 turns one login into a process-wide DoS:
  // cap the cost before handing the hash to the native implementation.
  const m = Number(record.params.m);
  const t = Number(record.params.t);
  const p = Number(record.params.p);
  if (!Number.isInteger(m) || m < 1 || !Number.isInteger(t) || t < 1 || !Number.isInteger(p) || p < 1) {
    return MALFORMED;
  }
  const violation = argon2Violation(
    { memoryCost: m, timeCost: t, parallelism: p },
    resolveVerifyLimits(options.limits),
  );
  if (violation) {
    return overLimit(violation);
  }
  if (!isSaneHashLength(record.hash)) {
    return MALFORMED;
  }
  const impl = await loadArgon2();
  const pwBytes = tryNormalize(password);
  if (!pwBytes) {
    return MISS;
  }
  try {
    return { valid: await impl.verify(record.raw, pwBytes) };
  } catch {
    // The `argon2` package throws on malformed input rather than returning false.
    return MALFORMED;
  }
}

/**
 * @param {string | Buffer | Uint8Array} password
 * @param {ParsedHash} record
 * @param {CoreOptions} [options]
 * @returns {Promise<VerifyOutcome>}
 */
export async function verifyBcryptRecord(password, record, options = {}) {
  if (record.algorithm !== 'bcrypt') {
    return MALFORMED;
  }
  // The bcrypt format admits rounds up to 31: 2^31 key-schedule iterations
  // computed in pure-JS bcryptjs. A single poisoned row could hang the process.
  const rounds = Number(record.params.rounds);
  if (!Number.isInteger(rounds) || rounds < 4) {
    return MALFORMED;
  }
  const violation = bcryptViolation({ rounds }, resolveVerifyLimits(options.limits));
  if (violation) {
    return overLimit(violation);
  }
  const pwBytes = tryNormalize(password);
  if (!pwBytes) {
    return MISS;
  }
  // Short inputs are identical in every mode; only long ones have a legacy form.
  const modes = options.mode
    ? [options.mode]
    : pwBytes.length > BCRYPT_MAX_INPUT_BYTES
      ? ['prehash-v2', 'prehash']
      : ['prehash-v2'];
  const impl = await loadBcrypt();
  for (const mode of modes) {
    let prepared;
    try {
      prepared = preparePasswordForBcrypt(pwBytes, mode);
    } catch {
      return MISS;
    }
    let ok = false;
    try {
      ok = await impl.compare(isBuffer(prepared) ? prepared.toString('utf8') : prepared, record.raw);
    } catch {
      return MISS;
    }
    if (ok) {
      return { valid: true, needsRehash: mode === 'prehash' && !options.mode };
    }
  }
  return MISS;
}
