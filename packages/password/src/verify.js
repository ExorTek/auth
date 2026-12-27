import { PasswordError, ErrorCode } from './errors.js';
import { parseHash } from './phc.js';
import * as scrypt from './algorithms/scrypt.js';
import {
  verifyArgon2Record,
  verifyBcryptRecord,
  verifyPbkdf2Record,
  verifyScryptRecord,
  recordViolation,
} from './internal/verify-record.js';
import { resolveVerifyLimits } from './internal/limits.js';
import * as pbkdf2 from './algorithms/pbkdf2.js';
import * as argon2 from './algorithms/argon2.js';
import * as bcrypt from './algorithms/bcrypt.js';
import { isString } from '@exortek/shared/predicates';
import { assertDecoyOption, createDecoy, resolveDecoy } from './internal/decoy.js';
import { assertLimiterOption } from './internal/run-limited.js';
import { resolveBcryptModes } from './internal/bcrypt-input.js';
import { assertNormalizeOption } from './internal/normalize.js';

// Static route table: one lookup per call, the parsed record handed through
// so the stored hash is parsed once. Only bcrypt reads `modes`.
/** @type {Readonly<Record<string, (pw: string | Buffer | Uint8Array, record: import('./phc.js').ParsedHash, opts: RouteOptions) => Promise<import('./internal/verify-record.js').VerifyOutcome>>>} */
const ROUTES = Object.freeze({
  scrypt: (pw, record, opts) => verifyScryptRecord(pw, record, opts),
  'pbkdf2-sha256': (pw, record, opts) => verifyPbkdf2Record(pw, record, opts),
  'pbkdf2-sha512': (pw, record, opts) => verifyPbkdf2Record(pw, record, opts),
  argon2id: (pw, record, opts) => verifyArgon2Record(pw, record, opts),
  argon2i: (pw, record, opts) => verifyArgon2Record(pw, record, opts),
  argon2d: (pw, record, opts) => verifyArgon2Record(pw, record, opts),
  bcrypt: (pw, record, opts) => verifyBcryptRecord(pw, record, { ...opts, modes: opts.bcryptModes }),
});

export { createDecoy };

/**
 * @typedef {import('./internal/decoy.js').DecoyAlgorithm} DecoyAlgorithm
 */

/**
 * @typedef {object} VerifyOptions
 * @property {import('./internal/limits.js').VerifyLimits} [limits]
 *   Ceilings for the stored hash's cost parameters; see {@link VerifyOptionsLimits}.
 * @property {import('./algorithms/bcrypt.js').BcryptMode | import('./algorithms/bcrypt.js').BcryptMode[]} [bcryptMode]
 *   Forwarded to the bcrypt backend when the stored hash is bcrypt-shaped.
 *   Default (unset): `'prehash-v2'`, falling back to legacy `'prehash'` for long passwords.
 *   A list is tried in order, e.g. `['prehash-v2', 'truncate']` for a table
 *   that also holds hashes imported from another bcrypt library. An unknown
 *   mode throws `INVALID_ARGUMENT` whatever the stored hash.
 * @property {import('./internal/run-limited.js').LimiterOption} [limiter]
 *   Concurrency cap for the backend call, e.g. `createLimiter()`. Default:
 *   the package's shared limiter (max(1, UV_THREADPOOL_SIZE − 1) concurrent
 *   scrypt / PBKDF2 / argon2 calls, one bcryptjs call, 256 waiting; past
 *   that the call rejects with `QUEUE_FULL`). `false` runs the call directly.
 * @property {import('./internal/normalize.js').NormalizeForm} [normalize='NFKC']
 *   Unicode normalisation applied to the candidate before it is hashed. Pass
 *   the value the stored hash was minted with: `'NFC'` for SP 800-63B-4
 *   §3.1.1.2, `false` to verify the password as received (ASVS 5.0 V6.2.8).
 */

/**
 * @typedef {object} VerifyOptionsLimits
 * @property {import('./internal/limits.js').VerifyLimits} [limits]
 *   Ceilings for the cost parameters of the stored hash. Defaults are about
 *   4x the `sensitive` preset; a stored hash above them returns `false`
 *   without doing the work. Raise them only if you mint heavier hashes.
 */

/**
 * @typedef {VerifyOptions & {
 *   decoy?: string | { algorithm: DecoyAlgorithm, params?: object }
 * }} ConstantTimeVerifyOptions
 *   `decoy`: the hash (or algorithm + params) used when there is no usable
 *   stored hash. Match your real hashes so both paths cost the same.
 */

/**
 * Verify a candidate password against a stored hash of any supported
 * algorithm. The algorithm is auto-detected from the hash's PHC prefix
 * (or the bcrypt `$2b$` shape) — this is the fast path for login
 * handlers that store hashes from multiple algorithms during migration.
 *
 * Returns `false` on any mismatch, including unrecognised or malformed
 * stored values. The only exception raised is `MISSING_PEER_DEP` — if
 * the stored hash's algorithm needs `argon2` or `bcryptjs` and neither
 * is installed, we surface that as an actionable error rather than
 * silently returning `false` (which would look like a wrong password
 * and mask the misconfiguration).
 *
 * @example
 * // Login handler with silent migration
 * const ok = await password.verify(input, user.pwHash)
 * if (!ok) return unauthorized()
 * if (password.needsRehash(user.pwHash)) {
 *   await db.users.update(user.id, { pwHash: await password.scrypt.hash(input) })
 * }
 * return signIn()
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} storedHash
 * @param {VerifyOptions} [options]
 * @returns {Promise<boolean>}
 * @throws {PasswordError} With `code: MISSING_PEER_DEP` if the algorithm's
 *                        backend peer is not installed, and `QUEUE_FULL`
 *                        when the limiter's queue is full (map it to 503).
 */
export async function verify(password, storedHash, options = {}) {
  const routeOptions = resolveRouteOptions(options, 'verify');
  if (!isString(storedHash) || storedHash.length === 0) {
    return false;
  }
  const record = parseHash(storedHash);
  const route = record && ROUTES[record.algorithm];
  if (!record || !route) {
    return false;
  }
  return settle(await route(password, record, routeOptions));
}

/**
 * @typedef {object} RouteOptions
 * @property {import('./internal/limits.js').VerifyLimits} [limits]
 * @property {import('./internal/run-limited.js').LimiterOption} [limiter]
 * @property {string[]} [bcryptModes]
 * @property {import('./internal/normalize.js').NormalizeForm} [normalize]
 */

/**
 * Check the options every route reads, up front and for every stored hash:
 * a bad `bcryptMode` must not surface only when a bcrypt row comes along.
 *
 * @param {VerifyOptions} options
 * @param {string} fn
 * @returns {RouteOptions}
 */
function resolveRouteOptions(options, fn) {
  assertLimiterOption(options.limiter, `${fn}.options.limiter`);
  assertNormalizeOption(options.normalize, `${fn}.options.normalize`);
  return {
    limits: options.limits,
    limiter: options.limiter,
    normalize: options.normalize,
    bcryptModes: resolveBcryptModes(options.bcryptMode, `${fn}.options.bcryptMode`),
  };
}

let overLimitWarned = false;

/**
 * A stored hash above the active cost limits is refused without running the
 * KDF, so the correct password stops working for that account. Say so once
 * per process: after lowering the limits, rows minted under the old ones
 * would otherwise fail silently.
 *
 * @param {import('./internal/verify-record.js').VerifyOutcome} outcome
 * @returns {boolean}
 */
function settle(outcome) {
  if (outcome.refused === 'limits' && !overLimitWarned) {
    overLimitWarned = true;
    process.emitWarning(
      `A stored password hash exceeds the verify limit ${outcome.limit}, so it was refused without checking ` +
        'the password. Raise options.limits if you minted such hashes on purpose; needsRehash() reports these rows.',
      { code: 'EXORTEK_PASSWORD_OVER_LIMIT' },
    );
  }
  return outcome.valid;
}

/**
 * Detect the algorithm behind an arbitrary stored hash. Useful for
 * telemetry ("what fraction of my users still on bcrypt?") and for
 * gating migration behaviour. Returns `null` for values this package
 * doesn't recognise.
 *
 * @param {string} storedHash
 * @returns {import('./phc.js').PasswordAlgorithm | null}
 */
export function identifyAlgorithm(storedHash) {
  const record = parseHash(storedHash);
  return record ? record.algorithm : null;
}

/**
 * Verify a candidate password against a stored hash *without* leaking
 * whether the account exists via response time. When `storedHash` is
 * missing, or is not a hash this package can verify (a `!`-locked account,
 * a legacy format), we still run a full verify against a decoy hash — the
 * failed lookup path takes the same wall-clock time as a real
 * wrong-password path.
 *
 * This closes the classic user-enumeration timing attack:
 *
 *   POST /login {email:  existing@…, password: wrong}   → 200ms → 401
 *   POST /login {email:  missing@…,  password: wrong}   → 200ms → 401  ✓
 *
 * **Match the decoy to your real hashes.** Pass `options.decoy` as the
 * algorithm and parameters you hash with (`{ algorithm, params }`) or as a
 * ready hash string. Without it the decoy is scrypt at this package's
 * defaults, a one-time process warning is emitted, and an application
 * storing argon2id or bcrypt can be told apart by timing.
 *
 * @example
 * await password.createDecoy('argon2id', myArgonParams) // once, at boot
 * const user = await db.users.findByEmail(input.email)
 * const ok = await password.constantTimeVerify(input.password, user?.pw_hash, {
 *   decoy: { algorithm: 'argon2id', params: myArgonParams },
 * })
 * if (!ok) return unauthorized()   // same message and timing either way
 *
 * @param {string | Buffer | Uint8Array} input
 * @param {string | null | undefined} storedHash
 * @param {ConstantTimeVerifyOptions} [options]
 * @returns {Promise<boolean>}
 */
export async function constantTimeVerify(input, storedHash, options = {}) {
  const routeOptions = resolveRouteOptions(options, 'constantTimeVerify');
  // Checked before the stored hash: a bad decoy must fail for every user,
  // not only on the unknown-user path.
  assertDecoyOption(options.decoy, 'constantTimeVerify.options.decoy');
  const record = isString(storedHash) && storedHash.length > 0 ? parseHash(storedHash) : null;
  const route = record && ROUTES[record.algorithm];
  if (record && route) {
    const outcome = await route(input, record, routeOptions);
    const valid = settle(outcome);
    if (!outcome.refused) {
      return valid;
    }
  }
  // No usable hash, or one refused before the KDF ran (above the limits,
  // malformed parameters) — run the decoy verify to burn the same time
  // budget. We always return `false` regardless of the decoy's result.
  const decoy = await resolveDecoy(options.decoy);
  await verify(input, decoy, options);
  return false;
}

/**
 * @typedef {object} NeedsRehashOptions
 * @property {'argon2id' | 'argon2i' | 'argon2d' | 'scrypt' | 'bcrypt' | 'pbkdf2-sha256' | 'pbkdf2-sha512'} [target]
 *   The algorithm you'd rehash *to*. Defaults to the stored hash's own
 *   algorithm (compared against the current default parameters). If the stored hash is on a
 *   different algorithm we return `true` — that's the whole point of
 *   this helper in a migration scenario.
 * @property {object} [params]
 *   Target parameters — forwarded to the target algorithm's
 *   `needsRehash`. See the individual algo modules for the shape.
 * @property {import('./internal/limits.js').VerifyLimits} [limits]
 *   The limits you pass to `verify`. A stored hash above them is reported
 *   as needing a rehash: verify refuses it, so it can never log in as is.
 */

/**
 * Cross-algorithm rehash check. Returns `true` when the stored hash is
 * either (a) on a different algorithm than the target or (b) on the same
 * algorithm but with weaker parameters than the target.
 *
 * Without `options.target` the check keeps the stored algorithm and only
 * compares parameters against this package's current defaults, so an
 * argon2id user is not flagged on every login. Pass `{ target }` to plan
 * a migration to a different algorithm.
 *
 * @param {string} storedHash
 * @param {NeedsRehashOptions} [options]
 * @returns {boolean}
 */
export function needsRehash(storedHash, options = {}) {
  const params = options.params ?? {};
  const record = parseHash(storedHash);
  if (!record) {
    return true;
  }
  if (recordViolation(record, resolveVerifyLimits(options.limits, 'needsRehash.options.limits'))) {
    return true;
  }
  // No explicit target means "same algorithm, current default parameters".
  const target = options.target ?? record.algorithm;
  if (target === 'scrypt') {
    return scrypt.needsRehash(storedHash, params);
  }
  if (target === 'argon2id' || target === 'argon2i' || target === 'argon2d') {
    return argon2.needsRehash(storedHash, { type: target, ...params });
  }
  if (target === 'bcrypt') {
    return bcrypt.needsRehash(storedHash, params);
  }
  if (target === 'pbkdf2-sha256' || target === 'pbkdf2-sha512') {
    const hashName = target === 'pbkdf2-sha256' ? 'sha256' : 'sha512';
    return pbkdf2.needsRehash(storedHash, { hash: hashName, ...params });
  }
  throw new PasswordError(
    ErrorCode.UNSUPPORTED_ALGORITHM,
    `needsRehash: target must be 'scrypt' | 'argon2id' | 'argon2i' | 'argon2d' | 'bcrypt' | 'pbkdf2-sha256' | 'pbkdf2-sha512'; got '${target}'`,
  );
}
