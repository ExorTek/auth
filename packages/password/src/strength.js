/**
 * @typedef {'too-short' | 'single-class' | 'repetition' | 'sequential' | 'keyboard-walk' | 'common-password' | 'common-password-substitution' | 'common-password-suffix' | 'contains-user-info'} Weakness
 */

/**
 * @typedef {object} StrengthResult
 * @property {0 | 1 | 2 | 3 | 4} score
 *   Coarse strength bucket:
 *     0 — trivially crackable (common password, or under 6 characters).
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
import { CHAR_CLASSES, containsAny } from './internal/text.js';
import { commonPasswords } from './internal/common-passwords.js';

/**
 * @typedef {object} StrengthOptions
 * @property {string[]} [userInfo]
 *   Substrings — usually the user's email, username, first name — that
 *   should not appear inside the password. Case-insensitive.
 */

// Longer inputs cannot be a list entry plus a short suffix.
const MAX_DICTIONARY_LENGTH = 64;
const MIN_BASE_LENGTH = 4;
const YEAR = /^(?:19|20)\d\d$/;

// Longest repeated block that is looked for ("abcabc" has a block of 3).
const MAX_BLOCK_LENGTH = 32;
const MIN_REPEATED_LENGTH = 6;

const MIN_WALK_LENGTH = 4;

// QWERTY rows, then the slanted columns ("1qaz", "2wsx", …).
const KEY_LINES = [
  '1234567890-=',
  'qwertyuiop[]',
  "asdfghjkl;'",
  'zxcvbnm,./',
  '1qaz',
  '2wsx',
  '3edc',
  '4rfv',
  '5tgb',
  '6yhn',
  '7ujm',
  '8ik,',
  '9ol.',
  '0p;/',
];

/**
 * Neighbouring key pair → the line and direction it travels along.
 *
 * @type {Map<string, number>}
 */
const KEY_STEPS = new Map(
  KEY_LINES.flatMap((line, index) =>
    Array.from(
      { length: line.length - 1 },
      (_, i) =>
        /** @type {[string, number][]} */ ([
          [line[i] + line[i + 1], index + 1],
          [line[i + 1] + line[i], -(index + 1)],
        ]),
    ).flat(),
  ),
);

// "1" reads as either "i" or "l", so each spelling is tried.
const LEET = { '@': 'a', 0: 'o', 3: 'e', 4: 'a', 5: 's', $: 's', 7: 't' };
const LEET_TABLES = [
  { ...LEET, 1: 'i' },
  { ...LEET, 1: 'l' },
];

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
  if (containsAny(lower, userInfo)) {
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

/**
 * 3+ of the same character in a row → "aaaa", "1111". The first two count.
 *
 * @param {string} s
 * @param {Uint8Array} predictable
 * @returns {boolean}
 */
function markRepeatedCharacters(s, predictable) {
  let found = false;
  for (let i = 2; i < s.length; i++) {
    if (s[i] === s[i - 1] && s[i] === s[i - 2]) {
      predictable[i] = 1;
      found = true;
    }
  }
  return found;
}

/**
 * A block written twice or more in a row → "abcabc", "Xk9!Xk9!". The first
 * copy and one more character (the repeat itself) count. One pass per block
 * length, so linear in the password length.
 *
 * @param {string} s
 * @param {Uint8Array} predictable
 * @returns {boolean}
 */
function markRepeatedBlocks(s, predictable) {
  let found = false;
  const longest = Math.min(MAX_BLOCK_LENGTH, s.length >> 1);
  for (let size = 2; size <= longest; size++) {
    const needed = Math.max(size, MIN_REPEATED_LENGTH - size);
    let matched = 0;
    for (let i = size; i < s.length; i++) {
      matched = s[i] === s[i - size] ? matched + 1 : 0;
      if (matched < needed) {
        continue;
      }
      found = true;
      // On first detection mark the whole stretch; afterwards one per step.
      const from = matched === needed ? i - needed + 2 : i;
      for (let j = from; j <= i; j++) {
        predictable[j] = 1;
      }
    }
  }
  return found;
}

/**
 * 4+ characters in an ascending/descending run of consecutive code points —
 * catches "1234", "abcd", "wxyz", "9876".
 *
 * @param {string} s
 * @param {Uint8Array} predictable
 * @returns {boolean}
 */
function markSequentialRuns(s, predictable) {
  return markRuns(s, predictable, i => {
    const diff = s.charCodeAt(i) - s.charCodeAt(i - 1);
    return diff === 1 || diff === -1 ? diff : 0;
  });
}

/**
 * 4+ neighbouring keys in one direction along a row or column — "qwer",
 * "lkjh", "1qaz".
 *
 * @param {string} s  Lower-cased.
 * @param {Uint8Array} predictable
 * @returns {boolean}
 */
function markKeyboardWalks(s, predictable) {
  return markRuns(s, predictable, i => KEY_STEPS.get(s[i - 1] + s[i]) ?? 0);
}

/**
 * Mark every run of at least `MIN_WALK_LENGTH` characters joined by the same
 * non-zero step. Only the first character of a run counts.
 *
 * @param {string} s
 * @param {Uint8Array} predictable
 * @param {(i: number) => number} stepAt  Step from `s[i - 1]` to `s[i]`; 0 → none.
 * @returns {boolean}
 */
function markRuns(s, predictable, stepAt) {
  let found = false;
  let previous = 0;
  let length = 1;
  for (let i = 1; i < s.length; i++) {
    const step = stepAt(i);
    length = step === 0 ? 1 : step === previous ? length + 1 : 2;
    previous = step;
    if (length < MIN_WALK_LENGTH) {
      continue;
    }
    found = true;
    const from = length === MIN_WALK_LENGTH ? i - length + 2 : i;
    for (let j = from; j <= i; j++) {
      predictable[j] = 1;
    }
  }
  return found;
}

/**
 * Find the common password a candidate is built from, if any, and what that
 * construction is worth in bits.
 *
 * @param {string} lower
 * @returns {{ weakness: Weakness, bits: number } | null}
 */
function matchCommonPassword(lower) {
  if (lower.length > MAX_DICTIONARY_LENGTH) {
    return null;
  }
  const list = commonPasswords();
  const listBits = Math.log2(list.size);
  if (list.has(lower)) {
    return { weakness: 'common-password', bits: listBits };
  }
  if (isListedThroughLeet(list, lower)) {
    return { weakness: 'common-password-substitution', bits: listBits + 1 };
  }

  let end = lower.length;
  while (end > 0 && !isAsciiLetter(lower[end - 1])) {
    end--;
  }
  const hasYear = YEAR.test(lower.slice(-4));
  // Try the year alone first: a base may itself end in a digit ("trustno12024").
  const cuts = hasYear ? [lower.length - 4, end] : [end];
  for (const cut of cuts) {
    const base = lower.slice(0, cut);
    if (cut === lower.length || base.length < MIN_BASE_LENGTH) {
      continue;
    }
    if (list.has(base) || isListedThroughLeet(list, base)) {
      return { weakness: 'common-password-suffix', bits: listBits + suffixBits(lower.slice(cut)) };
    }
  }
  return null;
}

/**
 * @param {Set<string>} list
 * @param {string} word  Lower-cased.
 * @returns {boolean}
 */
function isListedThroughLeet(list, word) {
  return LEET_TABLES.some(table => {
    const plain = word.replace(/[@$013457]/g, char => table[/** @type {keyof typeof table} */ (char)]);
    return plain !== word && list.has(plain);
  });
}

/**
 * A year is one guess among ~200; anything else costs per character.
 *
 * @param {string} suffix
 * @returns {number}
 */
function suffixBits(suffix) {
  const hasYear = YEAR.test(suffix.slice(-4));
  let bits = hasYear ? Math.log2(200) : 0;
  for (const char of hasYear ? suffix.slice(0, -4) : suffix) {
    bits += Math.log2(CHAR_CLASSES.digit.re.test(char) ? CHAR_CLASSES.digit.size : CHAR_CLASSES.symbol.size);
  }
  return bits;
}

/** @param {string} char */
function isAsciiLetter(char) {
  return CHAR_CLASSES.lower.re.test(char);
}
