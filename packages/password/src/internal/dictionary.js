// Common-password matching for `strength`: exact, l33t and suffixed forms.

import { commonPasswords } from './common-passwords.js';
import { CHAR_CLASSES } from './text.js';

/**
 * @typedef {import('../strength.js').Weakness} Weakness
 */

// Longer inputs cannot be a list entry plus a short suffix.
const MAX_DICTIONARY_LENGTH = 64;
const MIN_BASE_LENGTH = 4;
const YEAR = /^(?:19|20)\d\d$/;

// "1" reads as either "i" or "l", so each spelling is tried.
const LEET = { '@': 'a', 0: 'o', 3: 'e', 4: 'a', 5: 's', $: 's', 7: 't' };
const LEET_TABLES = [
  { ...LEET, 1: 'i' },
  { ...LEET, 1: 'l' },
];

/**
 * Find the common password a candidate is built from, if any, and what that
 * construction is worth in bits.
 *
 * @param {string} lower
 * @returns {{ weakness: Weakness, bits: number } | null}
 */
export function matchCommonPassword(lower) {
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

/**
 * The input and its plain spellings under each l33t table, without
 * duplicates: `'4l1c3'` → `['4l1c3', 'alice', 'allce']`.
 *
 * @param {string} word  Lower-cased.
 * @returns {string[]}
 */
export function leetSpellings(word) {
  const spellings = new Set([word]);
  for (const table of LEET_TABLES) {
    spellings.add(word.replace(/[@$013457]/g, char => table[/** @type {keyof typeof table} */ (char)]));
  }
  return [...spellings];
}
