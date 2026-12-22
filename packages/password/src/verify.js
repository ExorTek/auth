import { PasswordError, ErrorCode } from './errors.js';
import { parseHash } from './phc.js';
import * as scrypt from './algorithms/scrypt.js';
import * as pbkdf2 from './algorithms/pbkdf2.js';
import * as argon2 from './algorithms/argon2.js';
import * as bcrypt from './algorithms/bcrypt.js';
import { isString } from '@exortek/shared/predicates';
import { invalidArgument } from './internal/guards.js';
import { DEFAULT_VERIFY_LIMITS } from './internal/limits.js';

// Static route table — one lookup, no runtime allocations. The bcrypt
// entry accepts an extra option pass-through for `mode`; the others
// ignore extras.
/** @type {Readonly<Record<string, (pw: string | Buffer | Uint8Array, phc: string, opts?: VerifyOptions) => Promise<boolean>>>} */
const ROUTES = Object.freeze({
  scrypt: (pw, phc, opts) => scrypt.verify(pw, phc, { limits: opts?.limits }),
  'pbkdf2-sha256': (pw, phc, opts) => pbkdf2.verify(pw, phc, { limits: opts?.limits }),
  'pbkdf2-sha512': (pw, phc, opts) => pbkdf2.verify(pw, phc, { limits: opts?.limits }),
  argon2id: (pw, phc, opts) => argon2.verify(pw, phc, { limits: opts?.limits }),
  argon2i: (pw, phc, opts) => argon2.verify(pw, phc, { limits: opts?.limits }),
  argon2d: (pw, phc, opts) => argon2.verify(pw, phc, { limits: opts?.limits }),
  bcrypt: (pw, phc, opts) => bcrypt.verify(pw, phc, { mode: opts?.bcryptMode, limits: opts?.limits }),
});

/**
 * @typedef {object} VerifyOptions
 * @property {import('./internal/limits.js').VerifyLimits} [limits]
 *   Ceilings for the stored hash's cost parameters; see {@link VerifyOptionsLimits}.
 * @property {import('./algorithms/bcrypt.js').BcryptMode} [bcryptMode]
 *   Forwarded to the bcrypt backend when the stored hash is bcrypt-shaped.
 *   Default (unset): `'prehash-v2'`, falling back to legacy `'prehash'` for long passwords.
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
 *                        backend peer is not installed.
 */
export async function verify(password, storedHash, options = {}) {
  if (!isString(storedHash) || storedHash.length === 0) {
    return false;
  }
  const record = parseHash(storedHash);
  if (!record) {
    return false;
  }
  const route = ROUTES[record.algorithm];
  if (!route) {
    return false;
  }
  return route(password, storedHash, options);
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

// DECOYS
//
// `constantTimeVerify` burns a full verify against a decoy hash when there
// is no usable stored hash. The decoy must cost what a real verify costs,
// so it is minted with the caller's algorithm and parameters and cached per
// (algorithm, params) pair — one mint per process per configuration, never
// per request.
const DECOY_PASSWORD = 'constant-time-verify-decoy-never-a-real-password';
const DECOY_ALGORITHMS = Object.freeze([
  'argon2id',
  'argon2i',
  'argon2d',
  'scrypt',
  'bcrypt',
  'pbkdf2-sha256',
  'pbkdf2-sha512',
]);
const DEFAULT_DECOY = Object.freeze({ algorithm: 'scrypt', params: scrypt.scryptDefaults });
const decoyCache = new Map();
let decoyWarned = false;

/**
 * @typedef {'argon2id' | 'argon2i' | 'argon2d' | 'scrypt' | 'bcrypt' | 'pbkdf2-sha256' | 'pbkdf2-sha512'} DecoyAlgorithm
 */

// A decoy is never stored or checked for a real user, so its mint skips the
// cost ceilings. Throwing there would fire on the unknown-user path only and
// tell an attacker which accounts exist; verify() then refuses the decoy the
// same way it refuses a real hash with those params.
const UNBOUNDED_LIMITS = Object.freeze(
  Object.fromEntries(Object.keys(DEFAULT_VERIFY_LIMITS).map(key => [key, Number.MAX_SAFE_INTEGER])),
);

/**
 * @param {DecoyAlgorithm} algorithm
 * @param {object} input  Hash options of that algorithm.
 * @returns {Promise<string>}
 */
function mintDecoy(algorithm, input) {
  const params = { ...input, limits: UNBOUNDED_LIMITS };
  if (algorithm === 'scrypt') {
    return scrypt.hash(DECOY_PASSWORD, params);
  }
  if (algorithm === 'bcrypt') {
    return bcrypt.hash(DECOY_PASSWORD, params);
  }
  if (algorithm === 'pbkdf2-sha256' || algorithm === 'pbkdf2-sha512') {
    return pbkdf2.hash(DECOY_PASSWORD, {
      ...params,
      hash: /** @type {'sha256' | 'sha512'} */ (algorithm.slice('pbkdf2-'.length)),
    });
  }
  return argon2.hash(DECOY_PASSWORD, { ...params, type: algorithm });
}

/**
 * Mint (or fetch from cache) a decoy hash for `constantTimeVerify`. Call it
 * at boot with the algorithm and parameters your real hashes use, so the
 * first unknown-user login does not pay the one-off minting cost.
 *
 * @param {DecoyAlgorithm} algorithm
 * @param {object} [params]  The hash options you pass when hashing real passwords.
 *                           `limits` is ignored: a decoy is minted without cost ceilings.
 * @returns {Promise<string>}
 * @throws {PasswordError} `INVALID_ARGUMENT` for an unsupported algorithm.
 */
export function createDecoy(algorithm, params = {}) {
  if (!DECOY_ALGORITHMS.includes(algorithm)) {
    throw invalidArgument(
      `createDecoy.algorithm must be one of ${DECOY_ALGORITHMS.join(', ')}; got ${String(algorithm)}`,
    );
  }
  // `limits` does not change what is minted (see mintDecoy), so it stays out of the key.
  const cacheKey = `${algorithm}:${JSON.stringify({ ...params, limits: undefined })}`;
  let pending = decoyCache.get(cacheKey);
  if (!pending) {
    pending = mintDecoy(algorithm, params);
    // A failed mint (e.g. missing peer dependency) must not be cached.
    pending.catch(() => decoyCache.delete(cacheKey));
    decoyCache.set(cacheKey, pending);
  }
  return pending;
}

/**
 * @param {ConstantTimeVerifyOptions['decoy'] | null} decoy
 * @returns {Promise<string>}
 */
async function resolveDecoy(decoy) {
  if (isString(decoy) && decoy.length > 0) {
    return decoy;
  }
  if (decoy !== undefined && decoy !== null) {
    const spec = /** @type {{ algorithm: DecoyAlgorithm, params?: object }} */ (decoy);
    return createDecoy(spec.algorithm, spec.params);
  }
  if (!decoyWarned) {
    decoyWarned = true;
    process.emitWarning(
      'constantTimeVerify has no options.decoy, so unknown users are timed against scrypt defaults. ' +
        'If your stored hashes use another algorithm or other parameters, the two paths take different ' +
        'time and reveal which accounts exist. Pass options.decoy (see createDecoy).',
      { code: 'EXORTEK_PASSWORD_DECOY' },
    );
  }
  return createDecoy(DEFAULT_DECOY.algorithm, DEFAULT_DECOY.params);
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
  if (isString(storedHash) && storedHash.length > 0) {
    const record = parseHash(storedHash);
    if (record && ROUTES[record.algorithm]) {
      return verify(input, storedHash, options);
    }
  }
  // No usable hash — run the decoy verify to burn the same time budget.
  // We always return `false` regardless of the decoy's result.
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
