import { toBuffer } from '@exortek/shared/bytes';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { createHmac } from 'node:crypto';
import { UNAMBIGUOUS } from '@exortek/shared/crockford';
import { sampleAlphabet } from '@exortek/shared/sample';
import { number, object, optional, string } from '@exortek/shared/validate';
import { invalidArgument, parse, assertObject, assertNonEmptyString } from './internal/guards.js';
import { isArray, isString } from '@exortek/shared/predicates';

const NSchema = number().refine(
  (/** @type {any} */ v) => Number.isInteger(v) && v >= 1 && v <= 100,
  'must be an integer in [1, 100]',
);

// Codes are normalised by stripping whitespace and "-" and upper-casing, so
// an alphabet containing any of those (or repeating a character) would
// produce codes that no longer match after normalisation.
function isBackupAlphabet(/** @type {any} */ s) {
  const chars = [...s];
  return (
    chars.length >= 8 &&
    chars.length <= 256 &&
    new Set(chars).size === chars.length &&
    chars.every(c => !/[\s-]/u.test(c) && c === c.toUpperCase())
  );
}

const BackupCodesOptionsSchema = object({
  length: optional(
    number().refine(
      (/** @type {any} */ v) => Number.isInteger(v) && v >= 6 && v <= 32,
      'must be an integer in [6, 32]',
    ),
  ),
  groups: optional(
    number().refine((/** @type {any} */ v) => Number.isInteger(v) && v >= 1, 'must be a positive integer'),
  ),
  alphabet: optional(
    string().refine(isBackupAlphabet, 'must be 8-256 distinct, upper-case characters with no whitespace or "-"'),
  ),
});

/**
 * Ready-made shapes for the most common backup-code conventions.
 * Spread into `backupCodes` options to pick one, override individual
 * fields to tweak.
 *
 *   backupCodes(10, backupPresets.numeric)
 *   backupCodes(10, { ...backupPresets.long, groups: 3 })
 *
 * @type {Readonly<Record<'crockford' | 'numeric' | 'long' | 'hex' | 'short', BackupCodesOptions>>}
 */
export const backupPresets = Object.freeze({
  /**
   * Default — 10 unambiguous chars, dash-split into two groups of 5.
   * Matches the visual weight of a GitHub / Stripe recovery code.
   */
  crockford: Object.freeze({ length: 10, groups: 2, alphabet: UNAMBIGUOUS }),

  /**
   * 8-digit numeric, split into 2 groups of 4 — Google's account
   * recovery code convention. Easiest to type on a mobile keypad.
   * Trades ~22 bits of entropy vs `crockford` for ergonomics. About 26.6
   * bits: requires rate limiting.
   */
  numeric: Object.freeze({ length: 8, groups: 2, alphabet: '0123456789' }),

  /**
   * Enterprise-flavour recovery code — 12 unambiguous chars split into
   * 3 groups of 4 (`ABCD-EFGH-JKMN`). More entropy, more typing.
   */
  long: Object.freeze({ length: 12, groups: 3, alphabet: UNAMBIGUOUS }),

  /**
   * 8-char hex, dash-split. Classic sysadmin look — `3F4A-9B2C`.
   * 32 bits: requires rate limiting.
   */
  hex: Object.freeze({ length: 8, groups: 2, alphabet: '0123456789ABCDEF' }),

  /**
   * Small footprint — 6 unambiguous chars, ungrouped (`ABC7Y2`).
   * For low-friction recovery flows where the user reads codes off a
   * phone screen instead of a printed sheet. ~29 bits of entropy per
   * code; pair with rate-limiting.
   */
  short: Object.freeze({ length: 6, groups: 1, alphabet: UNAMBIGUOUS }),
});

/**
 * @typedef {object} BackupCodesOptions
 * @property {number} [length=10]
 *   Total number of characters per code (excluding group separators).
 *   10 chars from a 30-symbol alphabet = 49 bits of entropy per code —
 *   comfortably beyond brute-force even with weak server-side hashing.
 * @property {number} [groups=2]
 *   How many dash-separated groups to visually split the code into
 *   for readability. Set to `1` to disable grouping.
 * @property {string} [alphabet]
 *   Override the character set. The default is Crockford Base32 without
 *   `0` and `1`: no 0/O/1/I/L/U is ever printed. Codes issued earlier
 *   may contain `0` and `1`; they still verify, and a typed `O`, `I` or
 *   `L` reads as `0`, `1` or `1`.
 */

/**
 * Generate a batch of one-time recovery codes.
 *
 * Codes are formatted like `ABCDE-FGH23` — dash-separated for easy
 * transcription from a paper printout, uppercase only, no ambiguous
 * characters.
 *
 * The caller is responsible for **hashing** the codes before storage
 * (bcrypt / argon2 / a strong HMAC keyed with a server secret — do
 * NOT store them raw). See the README for a worked example.
 *
 * @param {number} [n=10]                 How many codes to generate.
 * @param {BackupCodesOptions} [options]
 * @returns {string[]}
 */
export function backupCodes(n = 10, options = {}) {
  parse(NSchema, n, 'backupCodes.n');
  parse(BackupCodesOptionsSchema, options, 'backupCodes.options');
  const length = options.length ?? 10;
  const groups = options.groups ?? 2;
  const alphabet = options.alphabet ?? UNAMBIGUOUS;

  if (groups > length) {
    throw invalidArgument(`backupCodes.options.groups: must be ≤ length (${length}); got ${groups}`);
  }

  const groupSize = Math.floor(length / groups);
  const remainder = length % groups;

  const out = [];
  for (let i = 0; i < n; i++) {
    const raw = sampleAlphabet(alphabet, length);
    if (groups === 1) {
      out.push(raw);
      continue;
    }
    // Distribute the remainder across the first N groups so no group is
    // notably shorter than the rest.
    const parts = [];
    let offset = 0;
    for (let g = 0; g < groups; g++) {
      const size = groupSize + (g < remainder ? 1 : 0);
      parts.push(raw.slice(offset, offset + size));
      offset += size;
    }
    out.push(parts.join('-'));
  }
  return out;
}

/**
 * Normalize a user-supplied code to the format `backupCodes` returns
 * so timing-safe compare works. Strips whitespace, uppercases, and
 * removes dashes. With the default Crockford reading it also maps the
 * look-alikes a user types by hand: `O` to `0`, `I` and `L` to `1`.
 *
 * @param {string} input
 * @param {{ crockford?: boolean }} [options]
 *   `crockford` (default `true`) enables the look-alike mapping. Pass
 *   `false` for a custom alphabet that uses `O`, `I` or `L` as real
 *   characters.
 * @returns {string}
 */
export function normalizeBackupCode(input, options = {}) {
  if (!isString(input) || input.length === 0) {
    return '';
  }
  const clean = input.replace(/[\s-]+/g, '').toUpperCase();
  return options.crockford === false ? clean : clean.replace(/O/g, '0').replace(/[IL]/g, '1');
}

/**
 * Timing-safe compare between a user-supplied code and a candidate.
 * Both sides are normalized first (whitespace / dashes / case).
 *
 * Use this to check the user's input against every unused stored code
 * *without* short-circuiting on mismatch length, so an attacker can't
 * distinguish "wrong format" from "wrong value" from timing.
 *
 * @param {string} candidate  What the user submitted.
 * @param {string} stored     One of the codes you saved at enrollment.
 * @param {{ crockford?: boolean }} [options]  See {@link normalizeBackupCode}.
 * @returns {boolean}
 */
export function compareBackupCode(candidate, stored, options) {
  const a = normalizeBackupCode(candidate, options);
  const b = normalizeBackupCode(stored, options);
  if (a.length === 0 || b.length === 0) {
    return false;
  }
  // The shared compare is length-safe: a mismatch burns a comparison
  // instead of short-circuiting, so "wrong length" is not
  // distinguishable from "wrong value" via timing.
  return timingSafeEqual(toBuffer(a, 'a'), toBuffer(b, 'b'));
}

// HASHED CODES

const MIN_SECRET_BYTES = 32;
const HASH_LABEL = 'exortek-otp-backup-v1\0';

function backupKey(/** @type {string | Buffer | Uint8Array} */ secret) {
  const bytes = isString(secret) ? Buffer.from(secret, 'utf8') : secret;
  if (!(bytes instanceof Uint8Array) || bytes.length < MIN_SECRET_BYTES) {
    throw invalidArgument(`backup code secret must be a string or Buffer of at least ${MIN_SECRET_BYTES} bytes`);
  }
  return bytes;
}

/**
 * Hash one backup code for storage: HMAC-SHA256 keyed with a server
 * secret, over the normalised code, base64url. Store this, never the
 * plaintext. Deterministic, so a candidate can be hashed and looked up.
 *
 * Keep the secret outside the database that holds the hashes, and note
 * the codes themselves are short: pair verification with a rate limit
 * (see {@link backupPresets}).
 *
 * @param {string} code
 * @param {string | Buffer | Uint8Array} secret  Server secret, at least 32 bytes.
 * @returns {string}
 * @throws {OtpError} `INVALID_ARGUMENT` for an empty code or short secret.
 */
export function hashBackupCode(code, secret) {
  const key = backupKey(secret);
  const normalized = normalizeBackupCode(code);
  if (normalized.length === 0) {
    throw invalidArgument('hashBackupCode.code must be a non-empty string');
  }
  return createHmac('sha256', key)
    .update(HASH_LABEL + normalized)
    .digest('base64url');
}

/**
 * Hash a list of backup codes with {@link hashBackupCode}.
 *
 * @param {string[]} codes
 * @param {string | Buffer | Uint8Array} secret
 * @returns {string[]}
 */
export function hashBackupCodes(codes, secret) {
  if (!isArray(codes)) {
    throw invalidArgument('hashBackupCodes.codes must be an array');
  }
  return codes.map(code => hashBackupCode(code, secret));
}

/**
 * Timing-safe scan of a candidate against a list of hashed codes
 * ({@link hashBackupCodes}). Every entry is compared even after a match.
 * Returns the index of the match or `null`. This only finds the code;
 * single use still needs an atomic delete, see {@link consumeBackupCode}.
 *
 * @param {string} candidate
 * @param {string[]} hashedList
 * @param {string | Buffer | Uint8Array} secret
 * @returns {number | null}
 */
export function verifyHashedBackupCode(candidate, hashedList, secret) {
  const key = backupKey(secret);
  if (!isArray(hashedList) || hashedList.length === 0 || normalizeBackupCode(candidate).length === 0) {
    return null;
  }
  const hashed = hashBackupCode(candidate, key);
  let matchIndex = null;
  for (let i = 0; i < hashedList.length; i++) {
    const stored = hashedList[i];
    const eq = isString(stored) && timingSafeEqual(toBuffer(hashed, 'a'), toBuffer(stored, 'b'));
    if (eq && matchIndex === null) {
      matchIndex = i;
    }
  }
  return matchIndex;
}

/**
 * @typedef {object} BackupCodeStore
 * @property {(key: string, hash: string) => Promise<boolean>} remove
 *   Atomically delete `hash` from the set stored under `key` and report
 *   whether it was there. Must be a single atomic operation, such as
 *   `DELETE … WHERE user_id = $1 AND hash = $2 RETURNING 1` or Redis
 *   `SREM`. A read followed by a write double-spends under concurrency.
 */

/**
 * Verify and spend a backup code in one step. Resolves `true` only for the
 * single caller whose `store.remove` actually deleted the hash, so
 * concurrent submissions of one code cannot all succeed.
 *
 * @param {string} candidate
 * @param {{ store: BackupCodeStore, key: string, secret: string | Buffer | Uint8Array }} options
 * @returns {Promise<boolean>}
 */
export async function consumeBackupCode(candidate, options) {
  assertObject(options, 'consumeBackupCode.options');
  assertNonEmptyString(options.key, 'consumeBackupCode.options.key');
  if (typeof options.store?.remove !== 'function') {
    throw invalidArgument('consumeBackupCode.options.store must provide a remove(key, hash) function');
  }
  const key = backupKey(options.secret);
  if (normalizeBackupCode(candidate).length === 0) {
    return false;
  }
  return (await options.store.remove(options.key, hashBackupCode(candidate, key))) === true;
}

/**
 * Timing-safe scan across a list of stored codes. Returns the index of
 * the first matching entry, or `null` when nothing matches. **Every**
 * entry is compared even after a match, so an attacker can't distinguish
 * "wrong code" from "wrong slot" through timing.
 *
 *   const idx = verifyBackupCode(userInput, user.backupCodes)
 *   if (idx === null) return res.status(401).end()
 *   await db.markBackupCodeUsed(userId, idx)   // single-use
 *
 * Store the codes **hashed** — bcrypt / argon2 / a strong keyed HMAC.
 * This helper hands off the compare to {@link compareBackupCode}, so
 * if your `storedList` is a list of plain strings the raw input is
 * matched against them directly; wire it into your hash routine
 * yourself when you're storing digests.
 *
 * @param {string} candidate       User-supplied code (any case / spacing).
 * @param {string[]} storedList    Your saved codes (in the order you
 *                                 want indices reported).
 * @param {{ crockford?: boolean }} [options]  See {@link normalizeBackupCode}.
 * @returns {number | null}        Zero-based index of the match, or null.
 */
export function verifyBackupCode(candidate, storedList, options) {
  if (!isArray(storedList) || storedList.length === 0) {
    return null;
  }
  let matchIndex = null;
  for (let i = 0; i < storedList.length; i++) {
    const eq = compareBackupCode(candidate, storedList[i], options);
    if (eq && matchIndex === null) {
      matchIndex = i;
    }
  }
  return matchIndex;
}
