// Structural detectors for `strength`. Each marks in `predictable` the
// characters a guesser gets for free and reports whether it found any.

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

/**
 * 3+ of the same character in a row → "aaaa", "1111". The first two count.
 *
 * @param {string} s
 * @param {Uint8Array} predictable
 * @returns {boolean}
 */
export function markRepeatedCharacters(s, predictable) {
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
export function markRepeatedBlocks(s, predictable) {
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
export function markSequentialRuns(s, predictable) {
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
export function markKeyboardWalks(s, predictable) {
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
