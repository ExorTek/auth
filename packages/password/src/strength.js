/**
 * @typedef {'too-short' | 'too-long' | 'single-class' | 'repetition' | 'sequential' | 'keyboard-walk' | 'common-password' | 'common-password-substitution' | 'common-password-suffix' | 'contains-user-info'} Weakness
 */

/**
 * @typedef {object} StrengthResult
 * @property {0 | 1 | 2 | 3 | 4} score
 *   Coarse strength bucket:
 *     0 — trivially crackable (common password, or under 6 characters),
 *         or longer than `hash()` accepts (`too-long`, not scanned).
 *     1 — cracked in seconds on a laptop.
 *     2 — cracked in hours to days on a small GPU cluster.
 *     3 — cracked in years on modest hardware.
 *     4 — infeasible on foreseeable hardware.
 *   Score is deliberately coarse — zxcvbn-style multi-class regression
 *   is out of scope for this package. If you need higher-fidelity
 *   scoring, run `zxcvbn` in your form validator and use this as a
 *   backend sanity check.
 * @property {number} entropyBits
 *   Rough entropy in bits, computed as
 *   `effectiveLength × log2(effectiveAlphabet)`, where characters that
 *   merely continue a run, walk or repeated block do not count. A password
 *   built on a common one is capped at the cost of guessing list entry plus
 *   suffix. Real entropy of a *human-chosen* password is often lower still;
 *   treat this as an upper bound.
 * @property {Weakness[]} weaknesses
 *   Machine-readable reasons the score is what it is. Empty for score 4.
 * @property {number} lengthAfterNormalize
 *   Unicode-normalized length (NFKC). Handy for policy checks that want
 *   to enforce a display-length rather than raw byte count.
 */

import { isArray, isString } from '@exortek/shared/predicates';
import { leetSpellings, matchCommonPassword } from './internal/dictionary.js';
import {
  markKeyboardWalks,
  markRepeatedBlocks,
  markRepeatedCharacters,
  markSequentialRuns,
} from './internal/patterns.js';
import { CHAR_CLASSES, containsAny } from './internal/text.js';
import { MAX_PASSWORD_BYTES } from './internal/normalize.js';

/**
 * @typedef {object} StrengthOptions
 * @property {string[]} [userInfo]
 *   Substrings — usually the user's email, username, first name — that
 *   should not appear inside the password. Case-insensitive.
 */

/**
 * Score how weak a candidate password is. Runs entirely offline —
 * character-class entropy estimate; repetition, sequential-run and
 * keyboard-walk detection; a bundled 10,000-entry common-password list
 * (also matched through l33t spellings and trailing years / digits /
 * symbols); and optional user-info substring match. It is not a breach
 * check — pair with `createHibpClient` (HIBP, network-based, k-anonymity)
 * for that.
 *
 * @param {unknown} password
 * @param {StrengthOptions} [options]
 * @returns {StrengthResult}
 */
export function strength(password, options = {}) {
  if (!isString(password) || password.length === 0) {
    return {
      score: 0,
      entropyBits: 0,
      weaknesses: ['too-short'],
      lengthAfterNormalize: 0,
    };
  }
  // Longer than hash() accepts: never a usable password, and normalising and
  // scanning it is synchronous work proportional to its length.
  if (password.length > MAX_PASSWORD_BYTES) {
    return { score: 0, entropyBits: 0, weaknesses: ['too-long'], lengthAfterNormalize: password.length };
  }
  const normalized = password.normalize('NFKC');
  /** @type {Weakness[]} */
  const weaknesses = [];

  if (normalized.length < 8) {
    weaknesses.push('too-short');
  }

  let alphabet = 0;
  let classesPresent = 0;
  for (const cls of Object.values(CHAR_CLASSES)) {
    if (cls.re.test(normalized)) {
      alphabet += cls.size;
      classesPresent++;
    }
  }
  if (classesPresent <= 1) {
    weaknesses.push('single-class');
  }

  const lower = normalized.toLowerCase();
  // 1 marks a character that a guesser gets for free from the ones before it.
  const predictable = new Uint8Array(lower.length);
  const repeatedChars = markRepeatedCharacters(normalized, predictable);
  const repeatedBlocks = markRepeatedBlocks(lower, predictable);
  if (repeatedChars || repeatedBlocks) {
    weaknesses.push('repetition');
  }
  if (markSequentialRuns(normalized, predictable)) {
    weaknesses.push('sequential');
  }
  if (markKeyboardWalks(lower, predictable)) {
    weaknesses.push('keyboard-walk');
  }

  const common = matchCommonPassword(lower);
  if (common) {
    weaknesses.push(common.weakness);
  }

  const userInfo = isArray(options.userInfo) ? options.userInfo : [];
  // Also through l33t spellings: "4l1c3" still contains "alice".
  if (userInfo.length > 0 && leetSpellings(lower).some(spelling => containsAny(spelling, userInfo))) {
    weaknesses.push('contains-user-info');
  }

  let effectiveLength = 0;
  for (let i = 0; i < predictable.length; i++) {
    effectiveLength += 1 - predictable[i];
  }
  let entropyBits = alphabet > 0 ? effectiveLength * Math.log2(alphabet) : 0;
  if (common) {
    const capitalisationBit = normalized === lower ? 0 : 1;
    entropyBits = Math.min(entropyBits, common.bits + capitalisationBit);
  }

  // Coarse bucketing. Anything under 6 characters collapses to 0
  // regardless of alphabet; otherwise map bits → score.
  let score;
  if (normalized.length < 6 || (common && common.weakness !== 'common-password-suffix')) {
    score = 0;
  } else if (entropyBits < 28) {
    score = 1;
  } else if (entropyBits < 60) {
    score = 2;
  } else if (entropyBits < 128) {
    score = 3;
  } else {
    score = 4;
  }
  // Downgrade if there are structural weaknesses regardless of raw bit count.
  if (score > 0 && (weaknesses.includes('sequential') || weaknesses.includes('repetition'))) {
    score = Math.max(1, score - 1);
  }
  if (score > 0 && weaknesses.includes('contains-user-info')) {
    score = Math.max(1, score - 2);
  }

  return {
    score: /** @type {0 | 1 | 2 | 3 | 4} */ (score),
    entropyBits: Math.round(entropyBits * 10) / 10,
    weaknesses,
    lengthAfterNormalize: normalized.length,
  };
}
