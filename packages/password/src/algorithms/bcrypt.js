import { createHash, createHmac } from 'node:crypto';

import { isBuffer } from '@exortek/shared/predicates';

import { PasswordError, ErrorCode } from '../errors.js';
import { normalizePassword } from '../internal/normalize.js';
import { parseHash } from '../phc.js';
import { invalidArgument } from '../internal/guards.js';
import { assertCost, bcryptViolation, resolveVerifyLimits } from '../internal/limits.js';

// OWASP Password Storage Cheat Sheet (2024): bcrypt is acceptable if
// argon2id / scrypt are unavailable. Work factor ≥ 10 is the floor;
// 12 is a common default on modern hardware and completes in ~200-300ms
// per verify. Anything above 14 gets uncomfortable for interactive
// logins.
const DEFAULTS = Object.freeze({
  rounds: 12,
  mode: 'prehash-v2',
});

// The infamous 72-byte input limit of the original Blowfish key schedule.
// bcrypt silently truncates longer input; passwords beyond this length
// are mapped to their first-72-bytes prefix — meaning a 100-char password
// hashes identically to its first 72 chars. Three ways out:
//
//   'prehash-v2' — HMAC-SHA-256 (fixed, domain-separated key) the password
//                first, then bcrypt the digest. Every byte contributes and
//                the digest is NOT a plain SHA-256, so a breached unsalted
//                SHA-256 of the passphrase is not a password-equivalent
//                ("hash shucking"). The default here.
//   'prehash'  — Legacy v1: plain SHA-256, base64. Kept so existing long-
//                password hashes keep verifying; `verify` falls back to it
//                when no `mode` is given. New hashes should use 'prehash-v2'.
//   'strict'   — Refuse passwords longer than 72 bytes. Safest, but the
//                caller has to reject the request explicitly at the API
//                layer.
//   'truncate' — Match bcrypt's own historical behaviour (silent truncate).
//                Included only so you can round-trip against hashes
//                produced by other libraries; do NOT choose this for new
//                deployments.
const BCRYPT_MAX_INPUT_BYTES = 72;
const PREHASH_V2_KEY = 'exortek-password-bcrypt-prehash-v1';

/**
 * @typedef {'prehash-v2' | 'prehash' | 'strict' | 'truncate'} BcryptMode
 */

/**
 * @typedef {object} BcryptHashOptions
 * @property {number} [rounds=12]
 *   Work factor. Each +1 doubles the compute cost. 10 is the minimum
 *   OWASP will accept; 12 is a modern default; 14 pushes verify to
 *   ~1s on typical server hardware.
 * @property {BcryptMode} [mode='prehash-v2']
 *   How to handle passwords longer than 72 bytes — see module notes.
 *   Default `'prehash-v2'` makes every byte contribute without making a
 *   plain SHA-256 digest of the password usable as the password.
 * @property {import('../internal/limits.js').VerifyLimits} [limits]
 *   Ceilings `rounds` must stay within (same shape as verify's); pass the
 *   same ones to verify().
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

// See argon2.js for the same one-time-cache pattern.
let impl = null;
let probed = false;

async function loadBcrypt() {
  if (probed) {
    if (impl) {
      return impl;
    }
    throw missingPeerError();
  }
  try {
    const mod = await import('bcryptjs');
    impl = mod.default ?? mod;
  } catch (cause) {
    probed = true;
    throw missingPeerError(cause);
  }
  probed = true;
  return impl;
}

function missingPeerError(cause) {
  return new PasswordError(
    ErrorCode.MISSING_PEER_DEP,
    "@exortek/password's bcrypt backend requires the 'bcryptjs' npm package. Install it as a peer:\n\n  yarn add bcryptjs\n\nbcryptjs is pure JavaScript (no native build) and works on Alpine, serverless, and edge runtimes. If you'd rather not use bcrypt at all, scrypt (Node native) or argon2 (peer) are better choices for new deployments.",
    cause ? { cause } : undefined,
  );
}

/**
 * Prepare a password for bcrypt input honouring the configured `mode`.
 * Returns the exact string / buffer that gets passed to the bcrypt call.
 * Exported for tests; not part of the public API.
 * @private
 */
export function preparePasswordForBcrypt(bytes, mode) {
  if (bytes.length <= BCRYPT_MAX_INPUT_BYTES) {
    return bytes;
  }
  if (mode === 'prehash-v2') {
    // Keyed + domain-separated: base64(HMAC-SHA-256). A fixed public key
    // already defeats replaying plain-SHA-256 breach corpora.
    return createHmac('sha256', PREHASH_V2_KEY).update(bytes).digest('base64');
  }
  if (mode === 'prehash') {
    // Legacy v1. SHA-256 → 32 bytes → base64 → 44 chars, comfortably within bcrypt's
    // 72-byte budget while collapsing arbitrary-length input into a
    // fixed-size domain. Encoding as base64 (rather than hex) keeps
    // more entropy per byte.
    return createHash('sha256').update(bytes).digest('base64');
  }
  if (mode === 'strict') {
    throw new PasswordError(
      ErrorCode.PASSWORD_TOO_LONG,
      `bcrypt rejects passwords over ${BCRYPT_MAX_INPUT_BYTES} bytes in 'strict' mode (input was ${bytes.length} bytes). Enable 'prehash' mode to allow arbitrary-length input, or use scrypt / argon2id which have no such limit.`,
      { details: { bytes: bytes.length, maxBytes: BCRYPT_MAX_INPUT_BYTES } },
    );
  }
  if (mode === 'truncate') {
    return bytes.subarray(0, BCRYPT_MAX_INPUT_BYTES);
  }
  throw invalidArgument(`bcrypt.options.mode must be 'prehash-v2' | 'prehash' | 'strict' | 'truncate'; got '${mode}'`);
}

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
  const rounds = options.rounds ?? DEFAULTS.rounds;
  const mode = options.mode ?? DEFAULTS.mode;
  assertRounds(rounds);
  assertCost(bcryptViolation({ rounds }, resolveVerifyLimits(options.limits, 'bcrypt.options.limits')), 'bcrypt');
  const pwBytes = normalizePassword(password);
  const prepared = preparePasswordForBcrypt(pwBytes, mode);
  const impl = await loadBcrypt();
  // bcryptjs 3.x expects a string; give it one. `prepared` is either a
  // Buffer (short input) or a base64 string (prehash mode) — normalise.
  return impl.hash(isBuffer(prepared) ? prepared.toString('utf8') : prepared, rounds);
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
 * explicit `mode` checks that mode only.
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} bcryptHash
 * @param {{ mode?: BcryptMode, limits?: import('../internal/limits.js').VerifyLimits }} [options]
 * @returns {Promise<boolean>}
 */
export async function verify(password, bcryptHash, options = {}) {
  return (await verifyDetailed(password, bcryptHash, options)).valid;
}

/**
 * Like {@link verify}, but also reports whether the hash should be
 * re-minted: `needsRehash` is `true` when the password only matched the
 * legacy `'prehash'` form (long password, hashed before `'prehash-v2'`).
 *
 * @param {string | Buffer | Uint8Array} password
 * @param {string} bcryptHash
 * @param {{ mode?: BcryptMode, limits?: import('../internal/limits.js').VerifyLimits }} [options]
 * @returns {Promise<{ valid: boolean, needsRehash: boolean }>}
 */
export async function verifyDetailed(password, bcryptHash, options = {}) {
  const miss = { valid: false, needsRehash: false };
  const record = parseHash(bcryptHash);
  if (!record || record.algorithm !== 'bcrypt') {
    return miss;
  }
  // Cap `rounds` on the verify side. The bcrypt string format admits
  // rounds up to 31, meaning 2^31 Blowfish key-schedule iterations
  // computed synchronously in pure-JS bcryptjs — a single poisoned
  // stored hash can hang the process indefinitely. The default ceiling
  // (16) is 16x the cost of the modern default of 12; see `limits`.
  const limits = resolveVerifyLimits(options.limits);
  const gotRounds = Number(record.params.rounds);
  if (!Number.isInteger(gotRounds) || gotRounds < 4 || bcryptViolation({ rounds: gotRounds }, limits)) {
    return miss;
  }
  let pwBytes;
  try {
    pwBytes = normalizePassword(password);
  } catch {
    return miss;
  }
  // Short inputs are identical in every mode; only long ones have a legacy form.
  const modes = options.mode
    ? [options.mode]
    : pwBytes.length > BCRYPT_MAX_INPUT_BYTES
      ? ['prehash-v2', 'prehash']
      : [DEFAULTS.mode];
  const impl = await loadBcrypt();
  for (const mode of modes) {
    let prepared;
    try {
      prepared = preparePasswordForBcrypt(pwBytes, mode);
    } catch {
      return miss;
    }
    let ok = false;
    try {
      ok = await impl.compare(isBuffer(prepared) ? prepared.toString('utf8') : prepared, bcryptHash);
    } catch {
      return miss;
    }
    if (ok) {
      return { valid: true, needsRehash: mode === 'prehash' && !options.mode };
    }
  }
  return miss;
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

function assertRounds(rounds) {
  if (!Number.isInteger(rounds) || rounds < 4 || rounds > 31) {
    throw invalidArgument(
      `bcrypt.options.rounds must be an integer in [4, 31]; got ${rounds}. OWASP 2024 minimum is 10; 12 is a modern default.`,
    );
  }
}
