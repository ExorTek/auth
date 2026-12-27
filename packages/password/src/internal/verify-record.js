import { pbkdf2 as pbkdf2Cb, scrypt as scryptCb } from 'node:crypto';
import { promisify } from 'node:util';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { isBuffer } from '@exortek/shared/predicates';
import { scryptMaxmem } from '@exortek/shared/kdf-params';
import { normalizePassword } from './normalize.js';
import { BCRYPT_MAX_INPUT_BYTES, preparePasswordForBcrypt } from './bcrypt-input.js';
import { loadArgon2, loadBcrypt } from './peer.js';
import { runLimited } from './run-limited.js';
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
 * @property {boolean} [needsRehash]    bcrypt only: matched a mode other than the first one.
 * @property {string} [mode]            bcrypt only: the mode that matched.
 */

/**
 * @typedef {object} CoreOptions
 * @property {VerifyLimits} [limits]
 * @property {number} [maxmem]          scrypt only.
 * @property {string[]} [modes]          bcrypt only: modes to try, in order (validated).
 * @property {import('./run-limited.js').LimiterOption} [limiter]
 * @property {import('./normalize.js').NormalizeForm} [normalize]  Validated by the caller.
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
 * @param {import('./normalize.js').NormalizeForm} [normalize]
 * @returns {Buffer | null}
 */
function tryNormalize(password, normalize) {
  try {
    return normalizePassword(password, { normalize });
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
  const pwBytes = tryNormalize(password, options.normalize);
  if (!pwBytes) {
    return MISS;
  }
  const { salt, hash } = record;
  // Parameters node:crypto rejects are a mismatch, not an exception.
  const derived = await runLimited(options.limiter, 'kdf', () =>
    scryptAsync(pwBytes, salt, hash.length, { N, r, p, maxmem: options.maxmem ?? scryptMaxmem(N, r) }).catch(
      () => null,
    ),
  );
  return derived ? { valid: timingSafeEqual(derived, hash) } : MALFORMED;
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
  const pwBytes = tryNormalize(password, options.normalize);
  if (!pwBytes) {
    return MISS;
  }
  const { salt, hash } = record;
  const derived = await runLimited(options.limiter, 'kdf', () =>
    pbkdf2Async(pwBytes, salt, iterations, hash.length, hashName).catch(() => null),
  );
  return derived ? { valid: timingSafeEqual(derived, hash) } : MALFORMED;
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
  const pwBytes = tryNormalize(password, options.normalize);
  if (!pwBytes) {
    return MISS;
  }
  // The `argon2` package throws on malformed input rather than returning false.
  const valid = await runLimited(options.limiter, 'kdf', async () => {
    try {
      return /** @type {boolean} */ (await impl.verify(record.raw, pwBytes));
    } catch {
      return null;
    }
  });
  return valid === null ? MALFORMED : { valid };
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
  const pwBytes = tryNormalize(password, options.normalize);
  if (!pwBytes) {
    return MISS;
  }
  // Without a choice, long passwords also try the legacy prehash form.
  const modes = options.modes ?? (pwBytes.length > BCRYPT_MAX_INPUT_BYTES ? ['prehash-v2', 'prehash'] : ['prehash-v2']);
  // Short inputs are identical in every mode: one compare is enough.
  const tried = pwBytes.length > BCRYPT_MAX_INPUT_BYTES ? modes : modes.slice(0, 1);
  const impl = await loadBcrypt();
  for (const [index, mode] of tried.entries()) {
    let prepared;
    try {
      prepared = preparePasswordForBcrypt(pwBytes, mode);
    } catch {
      // 'strict' refuses long input: that mode cannot match.
      continue;
    }
    const input = isBuffer(prepared) ? prepared.toString('utf8') : prepared;
    const ok = await runLimited(options.limiter, 'bcrypt', async () => {
      try {
        return /** @type {boolean} */ (await impl.compare(input, record.raw));
      } catch {
        return null;
      }
    });
    if (ok === null) {
      return MISS;
    }
    if (ok) {
      // A match on a later mode means the row was not minted the preferred way.
      return { valid: true, needsRehash: index > 0, mode };
    }
  }
  return MISS;
}

/**
 * The cost ceiling a parsed record exceeds under `limits`, if any. Records
 * whose cost parameters are not positive integers report `null`: they are
 * malformed, not over a limit.
 *
 * @param {ParsedHash} record
 * @param {Readonly<Required<VerifyLimits>>} limits
 * @returns {import('./limits.js').CostViolation | null}
 */
export function recordViolation(record, limits) {
  const num = (/** @type {string} */ key) => {
    const value = Number(record.params[key]);
    return Number.isInteger(value) && value >= 1 ? value : null;
  };
  if (record.algorithm === 'bcrypt') {
    const rounds = num('rounds');
    return rounds === null ? null : bcryptViolation({ rounds }, limits);
  }
  if (record.algorithm === 'pbkdf2-sha256' || record.algorithm === 'pbkdf2-sha512') {
    const iterations = num('i');
    const hash = record.algorithm === 'pbkdf2-sha256' ? 'sha256' : 'sha512';
    return iterations === null ? null : pbkdf2Violation({ hash, iterations }, limits);
  }
  if (record.algorithm === 'scrypt') {
    const [ln, r, p] = [num('ln'), num('r'), num('p')];
    return ln === null || ln > 24 || r === null || p === null ? null : scryptViolation({ N: 2 ** ln, r, p }, limits);
  }
  const [m, t, p] = [num('m'), num('t'), num('p')];
  return m === null || t === null || p === null
    ? null
    : argon2Violation({ memoryCost: m, timeCost: t, parallelism: p }, limits);
}
