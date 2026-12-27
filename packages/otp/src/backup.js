import { UNAMBIGUOUS } from '@exortek/shared/crockford';
import { sampleAlphabet } from '@exortek/shared/sample';
import { number, object, optional, string } from '@exortek/shared/validate';
import { invalidArgument, parse } from './internal/guards.js';

export { normalizeBackupCode, compareBackupCode, verifyBackupCode } from './internal/backup-compare.js';
export { hashBackupCode, hashBackupCodes, verifyHashedBackupCode, consumeBackupCode } from './internal/backup-hash.js';

/**
 * @typedef {object} BackupCodeStore
 * @property {(key: string, hash: string) => Promise<boolean | number>} remove
 *   Atomically delete `hash` from the set stored under `key` and report
 *   whether it was there: `true` / `false`, or the number of deleted
 *   entries (Redis `SREM` resolves `1` / `0`, a SQL `DELETE` reports a row
 *   count). Any other reply throws `INVALID_ARGUMENT`. Must be a single
 *   atomic operation, such as `DELETE … WHERE user_id = $1 AND hash = $2`
 *   or Redis `SREM`. A read followed by a write double-spends under
 *   concurrency.
 */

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
 *   backupCodes(10, backupPresets.strong) // ≥ 112 bits: HMAC storage is enough
 *
 * @type {Readonly<Record<'crockford' | 'numeric' | 'long' | 'hex' | 'short' | 'strong', BackupCodesOptions>>}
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

  /**
   * 24 unambiguous chars in 6 groups of 4 (`ABCD-EFGH-JKMN-PQRS-TVWX-YZ23`).
   * 24 × log2(30) ≈ 117.77 bits per code: at or above the 112 bits for
   * which OWASP ASVS 5.0 V6.5.2 and NIST SP 800-63B-4 §3.1.2.2 accept a
   * keyed HMAC (`hashBackupCodes`) for storage instead of a salted
   * password hash. Use it when the codes are stored that way.
   */
  strong: Object.freeze({ length: 24, groups: 6, alphabet: UNAMBIGUOUS }),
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
