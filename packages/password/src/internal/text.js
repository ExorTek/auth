/**
 * Character classes and the substring scan shared by `strength` and `policy`.
 */

import { isString } from '@exortek/shared/predicates';

// `symbol` covers ASCII printable non-alnum; extended-Unicode symbols count
// under `other`. `size` is the alphabet each class adds to the entropy estimate.
export const CHAR_CLASSES = /** @type {const} */ ({
  lower: { re: /[a-z]/, size: 26 },
  upper: { re: /[A-Z]/, size: 26 },
  digit: { re: /[0-9]/, size: 10 },
  symbol: { re: /[!-/:-@[-`{-~]/, size: 32 },
  other: { re: /[^\x20-\x7e]/, size: 100 },
});

/**
 * Whether any needle of at least `minLength` characters occurs in
 * `lowerHaystack`, ignoring case. Non-string needles are skipped.
 *
 * @param {string} lowerHaystack  Already lower-cased.
 * @param {unknown[]} needles
 * @param {number} [minLength=3]
 * @returns {boolean}
 */
export function containsAny(lowerHaystack, needles, minLength = 3) {
  return needles.some(bit => isString(bit) && bit.length >= minLength && lowerHaystack.includes(bit.toLowerCase()));
}
