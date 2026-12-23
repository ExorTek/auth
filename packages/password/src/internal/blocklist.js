// The blocklist check `policy()` runs by default (NIST SP 800-63B §5.1.1.2):
// list passwords, and passwords made of repetitive or sequential characters.

import { matchCommonPassword } from './dictionary.js';
import { markKeyboardWalks, markRepeatedBlocks, markRepeatedCharacters, markSequentialRuns } from './patterns.js';

// Fewer characters than this that a guesser does not get for free from the
// ones before them: "aaaaaaaaaaaa", "abcdefghijkl", "qwertyuiop".
const MIN_UNPREDICTABLE = 4;

/**
 * Whether a normalised password is a common one: a list entry (also through
 * l33t spellings or with a trailing year / digits / symbols), or built
 * almost entirely from runs, repeats and keyboard walks.
 *
 * @param {string} normalized  NFKC-normalised.
 * @returns {boolean}
 */
export function isCommonPassword(normalized) {
  const lower = normalized.toLowerCase();
  if (matchCommonPassword(lower)) {
    return true;
  }
  const predictable = new Uint8Array(lower.length);
  markRepeatedCharacters(normalized, predictable);
  markRepeatedBlocks(lower, predictable);
  markSequentialRuns(normalized, predictable);
  markKeyboardWalks(lower, predictable);
  let free = 0;
  for (const flag of predictable) {
    free += 1 - flag;
  }
  return free < MIN_UNPREDICTABLE;
}
