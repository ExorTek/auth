import { toBuffer } from '@exortek/shared/bytes';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { isArray, isString } from '@exortek/shared/predicates';

// Normalisation and plain-text comparison of backup codes.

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
 * `storedList` holds **plaintext** codes: the input is compared with
 * each entry as it is, so a list of hashes never matches. To store the
 * codes hashed, use `hashBackupCodes` at enrolment and
 * `verifyHashedBackupCode` / `consumeBackupCode` at redemption;
 * `consumeBackupCode` also spends a code atomically, which a
 * read-check-write around this helper does not.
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
