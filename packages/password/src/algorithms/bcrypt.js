import { isBuffer } from '@exortek/shared/predicates';

import { assertNormalizeOption, normalizePassword } from '../internal/normalize.js';
import { BCRYPT_MODES, preparePasswordForBcrypt, resolveBcryptModes } from '../internal/bcrypt-input.js';
import { loadBcrypt } from '../internal/peer.js';
import { verifyBcryptRecord } from '../internal/verify-record.js';
import { assertLimiterOption, runLimited } from '../internal/run-limited.js';
import { parseHash } from '../phc.js';
import { invalidArgument } from '../internal/guards.js';
import { assertCost, assertFloors, bcryptShortfall, bcryptViolation, resolveVerifyLimits } from '../internal/limits.js';

// OWASP Password Storage Cheat Sheet (2024): bcrypt is acceptable if
// argon2id / scrypt are unavailable. Work factor ≥ 10 is the floor;
// 12 is a common default on modern hardware and completes in ~200-300ms
// per verify. Anything above 14 gets uncomfortable for interactive
// logins.
const DEFAULTS = Object.freeze({
  rounds: 12,
  mode: 'prehash-v2',
});

/**
 * @typedef {'prehash-v2' | 'prehash' | 'strict' | 'truncate'} BcryptMode
 */

/**
 * @typedef {object} BcryptHashOptions
 * @property {number} [rounds=12]
 *   Work factor. Each +1 doubles the compute cost. 10 is the minimum
 *   OWASP will accept; 12 is a modern default; 14 pushes verify to
 *   ~1s on typical server hardware.
 * @property {boolean} [allowWeakParams=false]
 *   Mint below the floors hash() enforces (PBKDF2 100,000 / 50,000 iterations,
 *   scrypt N ≥ 2^14 and 16 MiB, argon2 7168 KiB, bcrypt 10 rounds, 16-byte
 *   salt). For tests and KAT vectors only.
 * @property {BcryptMode} [mode='prehash-v2']
 *   How to handle passwords longer than 72 bytes — see module notes.
 *   Default `'prehash-v2'` makes every byte contribute without making a
 *   plain SHA-256 digest of the password usable as the password.
 * @property {import('../internal/limits.js').VerifyLimits} [limits]
 *   Ceilings `rounds` must stay within (same shape as verify's); pass the
 *   same ones to verify().
 * @property {import('../internal/run-limited.js').LimiterOption} [limiter]
 *   Concurrency cap for the backend call (see `createLimiter`). Default: the
 *   package's shared limiter; `false` runs the call directly.
 * @property {import('../internal/normalize.js').NormalizeForm} [normalize='NFKC']
 *   Unicode normalisation applied before hashing: `'NFC'` for SP 800-63B-4
 *   §3.1.1.2, `false` to hash the password as received. Pass the same value
 *   to verify(): a hash only verifies under the form it was minted with.
 */

/**
 * @typedef {object} BcryptRehashCheck
 * @property {number} [rounds=12]
 * @property {BcryptMode} [mode]         Ignored: the stored hash does not
 *                                       record its mode, so `needsRehash`
 *                                       compares `rounds` only.
 */

/** Immutable defaults for {@link needsRehash} and preset consumers. */
export const bcryptDefaults = DEFAULTS;

/**
 * Hash a password with bcrypt via the `bcryptjs` npm package. Requires
 * the peer dependency; throws {@link PasswordError} with
 * `code: MISSING_PEER_DEP` and an actionable message if not installed.
 *
 * The returned string uses bcrypt's native format:
 *
 *   $2b$12$<22-char-salt><31-char-hash>
 *
 * **Note the 72-byte input limit** — see the `mode` option and the
 * module-level notes for how this package handles longer input.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {BcryptHashOptions} [options]
 * @returns {Promise<string>}
 */
export async function hash(password, options = {}) {
  assertLimiterOption(options.limiter, 'bcrypt.options.limiter');
  assertNormalizeOption(options.normalize, 'bcrypt.options.normalize');
  const rounds = options.rounds ?? DEFAULTS.rounds;
  const mode = options.mode ?? DEFAULTS.mode;
  if (!BCRYPT_MODES.includes(mode)) {
    throw invalidArgument(`bcrypt.options.mode must be one of ${BCRYPT_MODES.join(', ')}; got ${JSON.stringify(mode)}`);
  }
  assertRounds(rounds);
  assertCost(bcryptViolation({ rounds }, resolveVerifyLimits(options.limits, 'bcrypt.options.limits')), 'bcrypt');
  assertFloors([bcryptShortfall({ rounds })], 'bcrypt', options.allowWeakParams);
  const pwBytes = normalizePassword(password, { normalize: options.normalize });
  const prepared = preparePasswordForBcrypt(pwBytes, mode);
  const impl = await loadBcrypt();
  // bcryptjs 3.x expects a string; give it one. `prepared` is either a
  // Buffer (short input) or a base64 string (prehash mode) — normalise.
  const input = isBuffer(prepared) ? prepared.toString('utf8') : prepared;
  return runLimited(options.limiter, 'bcrypt', () => impl.hash(input, rounds));
}

/**
 * Verify a candidate password against a bcrypt hash. Returns `false` on
 * any mismatch, including malformed hashes and wrong algorithms.
 *
 * `mode` is **read from the caller's option** rather than being encoded
 * into the bcrypt string — bcrypt's format has no room for it. When it is
 * omitted, passwords over 72 bytes are checked as `'prehash-v2'` first and
 * then as legacy `'prehash'`, so hashes minted before v2 keep working; use
 * {@link verifyDetailed} to learn that only the legacy form matched. An
 * explicit `mode` checks that mode only; a list of modes is tried in order,
 * e.g. `['prehash-v2', 'truncate']` while a table holds both this
 * package's hashes and ones imported from another bcrypt library. An
 * unknown mode throws `INVALID_ARGUMENT`.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} bcryptHash
 * @param {{ mode?: BcryptMode | BcryptMode[], limits?: import('../internal/limits.js').VerifyLimits, limiter?: import('../internal/run-limited.js').LimiterOption, normalize?: import('../internal/normalize.js').NormalizeForm }} [options]
 * @returns {Promise<boolean>}
 */
export async function verify(password, bcryptHash, options = {}) {
  return (await verifyDetailed(password, bcryptHash, options)).valid;
}

/**
 * Like {@link verify}, but also reports which mode matched and whether the
 * hash should be re-minted: `needsRehash` is `true` when the password
 * matched a mode other than the first one tried — the legacy `'prehash'`
 * form by default (long password, hashed before `'prehash-v2'`), or a later
 * entry of a `mode` list.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} bcryptHash
 * @param {{ mode?: BcryptMode | BcryptMode[], limits?: import('../internal/limits.js').VerifyLimits, limiter?: import('../internal/run-limited.js').LimiterOption, normalize?: import('../internal/normalize.js').NormalizeForm }} [options]
 * @returns {Promise<{ valid: boolean, needsRehash: boolean, mode?: BcryptMode }>}
 */
export async function verifyDetailed(password, bcryptHash, options = {}) {
  assertLimiterOption(options.limiter, 'bcrypt.verify.options.limiter');
  assertNormalizeOption(options.normalize, 'bcrypt.verify.options.normalize');
  const modes = resolveBcryptModes(options.mode, 'bcrypt.verify.options.mode');
  const record = parseHash(bcryptHash);
  if (!record) {
    return { valid: false, needsRehash: false };
  }
  const outcome = await verifyBcryptRecord(password, record, { ...options, modes });
  return outcome.valid
    ? { valid: true, needsRehash: outcome.needsRehash === true, mode: /** @type {BcryptMode} */ (outcome.mode) }
    : { valid: false, needsRehash: false };
}

/**
 * @param {string} bcryptHash
 * @param {BcryptRehashCheck} [target]
 * @returns {boolean}
 */
export function needsRehash(bcryptHash, target = {}) {
  const record = parseHash(bcryptHash);
  if (!record || record.algorithm !== 'bcrypt') {
    return true;
  }
  const wantRounds = target.rounds ?? DEFAULTS.rounds;
  const gotRounds = Number(record.params.rounds);
  return gotRounds < wantRounds;
}

/** @param {number} rounds */
function assertRounds(rounds) {
  if (!Number.isInteger(rounds) || rounds < 4 || rounds > 31) {
    throw invalidArgument(
      `bcrypt.options.rounds must be an integer in [4, 31]; got ${rounds}. OWASP 2024 minimum is 10; 12 is a modern default.`,
    );
  }
}
