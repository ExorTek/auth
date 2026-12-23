import * as scrypt from '../algorithms/scrypt.js';
import * as pbkdf2 from '../algorithms/pbkdf2.js';
import * as argon2 from '../algorithms/argon2.js';
import * as bcrypt from '../algorithms/bcrypt.js';
import { isObject, isString } from '@exortek/shared/predicates';
import { parseHash } from '../phc.js';
import { invalidArgument } from './guards.js';
import { DEFAULT_VERIFY_LIMITS } from './limits.js';

/**
 * @typedef {import('../verify.js').ConstantTimeVerifyOptions} ConstantTimeVerifyOptions
 */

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
 * Throw INVALID_ARGUMENT unless `decoy` is absent, a hash string this
 * package can verify, or `{ algorithm, params? }` with a supported
 * algorithm. Checked before the stored hash is looked at, so a
 * misconfigured decoy fails for every user, not only for unknown ones.
 *
 * @param {unknown} decoy
 * @param {string} path
 */
export function assertDecoyOption(decoy, path) {
  if (decoy === undefined || decoy === null) {
    return;
  }
  if (isString(decoy)) {
    const record = parseHash(decoy);
    if (!record) {
      throw invalidArgument(`${path} must be a hash string this package can verify (see createDecoy)`);
    }
    return;
  }
  if (!isObject(decoy) || !DECOY_ALGORITHMS.includes(/** @type {any} */ (decoy).algorithm)) {
    throw invalidArgument(
      `${path} must be a hash string or { algorithm, params } with algorithm one of ${DECOY_ALGORITHMS.join(', ')}`,
    );
  }
  const { params } = /** @type {{ params?: unknown }} */ (decoy);
  if (params !== undefined && !isObject(params)) {
    throw invalidArgument(`${path}.params must be an object`);
  }
}

/**
 * @param {ConstantTimeVerifyOptions['decoy'] | null} decoy
 * @returns {Promise<string>}
 */
export async function resolveDecoy(decoy) {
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
