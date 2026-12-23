/**
 * Human-duration parser — the single source of truth across the
 * `@exortek/*` stack.
 *
 * Accepts:
 *   - `number` → **milliseconds** (Node's native time unit —
 *     `setTimeout`, `Date.now`, `PerformanceObserver` all use ms).
 *     Consumer packages that historically treated bare numbers as
 *     seconds (jwt, session) do the conversion at their own
 *     surface boundary if they want to preserve that convention.
 *   - `string` with a unit suffix — long / plural / short forms all
 *     work. Whitespace and fractional values tolerated on the input
 *     side; the output is always integer milliseconds after rounding.
 *
 * Returns: **milliseconds**. Callers that need integer seconds
 * (e.g. JWT `exp` claims per RFC 7519 NumericDate) divide by 1000 at
 * their surface boundary.
 *
 * Supported units:
 *
 *   | Unit | Short              | Long / plural                      |
 *   | ---- | ------------------ | ---------------------------------- |
 *   | ms   | `ms`               | `millisecond`, `milliseconds`      |
 *   | s    | `s`, `sec`         | `second`, `seconds`                |
 *   | m    | `m`, `min`         | `minute`, `minutes`                |
 *   | h    | `h`, `hr`          | `hour`, `hours`                    |
 *   | d    | `d`                | `day`, `days`                      |
 *   | w    | `w`, `wk`          | `week`, `weeks`                    |
 *   | y    | `y`, `yr`          | `year`, `years`  (365 d)           |
 *
 * Deliberately strict — anything the parser doesn't understand throws
 * instead of silently defaulting.
 */

const UNIT_MS = Object.freeze({
  ms: 1,
  millisecond: 1,
  milliseconds: 1,
  s: 1000,
  sec: 1000,
  second: 1000,
  seconds: 1000,
  m: 60_000,
  min: 60_000,
  minute: 60_000,
  minutes: 60_000,
  h: 3_600_000,
  hr: 3_600_000,
  hour: 3_600_000,
  hours: 3_600_000,
  d: 86_400_000,
  day: 86_400_000,
  days: 86_400_000,
  w: 604_800_000,
  wk: 604_800_000,
  week: 604_800_000,
  weeks: 604_800_000,
  y: 31_536_000_000,
  yr: 31_536_000_000,
  year: 31_536_000_000,
  years: 31_536_000_000,
});

// Note: no leading/trailing `\s*` — the caller trims first. Two `\s*` runs
// around the optional unit (`\s*([a-z]+)?\s*`) made this O(n^2) on hostile
// input like `"1" + " ".repeat(n) + "!"`; trimming plus a single interior
// `\s*` keeps matching linear.
const DURATION_RE = /^(-?\d+(?:\.\d+)?)\s*([a-z]+)?$/i;

const SUPPORTED_UNITS = 'ms, s, m, h, d, w, y (and long/plural forms)';

/**
 * Whether {@link parseDuration} accepts `text`: a number with an optional,
 * known unit suffix.
 *
 * @param {string} text
 * @returns {boolean}
 */
export function isDurationString(text) {
  const match = DURATION_RE.exec(text.trim());
  return match !== null && Object.hasOwn(UNIT_MS, (match[2] || 'ms').toLowerCase());
}

/**
 * Parse a human duration to milliseconds.
 *
 * @param {string | number} input
 * @returns {number} milliseconds (integer)
 * @throws {Error} on malformed input
 *
 * @example
 *   parseDuration(900)        // → 900       (ms)
 *   parseDuration('900')      // → 900       (unit-less string = ms too)
 *   parseDuration('500ms')    // → 500
 *   parseDuration('15m')      // → 900_000
 *   parseDuration('2 hours')  // → 7_200_000
 *   parseDuration('7d')       // → 604_800_000
 */
export function parseDuration(input) {
  if (typeof input === 'number') {
    if (!Number.isFinite(input)) {
      throw new Error(`parseDuration: numeric input must be finite; got ${input}`);
    }
    return inDateRange(Math.round(input), input);
  }
  if (typeof input !== 'string') {
    throw new TypeError(`parseDuration: expected string or number; got ${typeof input}`);
  }

  const match = DURATION_RE.exec(input.trim());
  if (!match) {
    throw new Error(
      `parseDuration: could not parse ${JSON.stringify(input)}. Examples: 900 (ms), '15m', '2h', '7d', '500ms', '30s'.`,
    );
  }
  const value = Number(match[1]);
  const unit = (match[2] || 'ms').toLowerCase();
  // Own keys only: a plain lookup would resolve `constructor` (and every
  // other Object.prototype member) to a function, turning '1constructor'
  // into NaN instead of an error.
  if (!Object.hasOwn(UNIT_MS, unit)) {
    throw new Error(`parseDuration: unknown time unit ${JSON.stringify(unit)}. Supported: ${SUPPORTED_UNITS}.`);
  }
  return inDateRange(Math.round(value * UNIT_MS[/** @type {keyof typeof UNIT_MS} */ (unit)]), input);
}

/** The largest span a `Date` can represent, in milliseconds (ECMA-262 §21.4.1.1). */
const MAX_DATE_MS = 8.64e15;

/**
 * A digit string can parse to `Infinity` or to 1e30 ms; added to `Date.now()`
 * such a value is no expiry at all (`new Date(…)` is invalid), so it is
 * refused here rather than at every call site.
 *
 * @param {number} ms
 * @param {string | number} input
 * @returns {number}
 */
function inDateRange(ms, input) {
  if (!Number.isSafeInteger(ms) || Math.abs(ms) > MAX_DATE_MS) {
    throw new Error(`parseDuration: ${shortInput(input)} is out of range (at most ${MAX_DATE_MS} ms)`);
  }
  return ms;
}

/**
 * @param {string | number} input
 * @returns {string}
 */
function shortInput(input) {
  const text = typeof input === 'string' ? input : String(input);
  return JSON.stringify(text.length > 32 ? `${text.slice(0, 32)}…` : text);
}

const BARE_NUMBER_RE = /^\s*(-?\d+(?:\.\d+)?)\s*$/;

/**
 * Parse a human duration to **seconds** — for NumericDate arithmetic (JWT
 * `exp` / `nbf`, store TTLs). Unlike {@link parseDuration}, a bare number
 * or numeric string is already seconds and passes through unchanged;
 * anything with a unit suffix is parsed as milliseconds and divided by 1000
 * (so the result may be fractional, e.g. `'500ms'` → `0.5`).
 *
 * @param {string | number} input
 * @returns {number} seconds
 * @throws {Error} on malformed input
 *
 * @example
 *   parseDurationSeconds(60)      // → 60
 *   parseDurationSeconds('60')    // → 60
 *   parseDurationSeconds('15m')   // → 900
 */
export function parseDurationSeconds(input) {
  if (typeof input === 'number') {
    if (!Number.isFinite(input)) {
      throw new Error(`parseDurationSeconds: numeric input must be finite; got ${input}`);
    }
    return secondsInDateRange(input, input);
  }
  if (typeof input !== 'string') {
    throw new TypeError(`parseDurationSeconds: expected string or number; got ${typeof input}`);
  }
  const bare = BARE_NUMBER_RE.exec(input);
  if (bare) {
    return secondsInDateRange(Number(bare[1]), input);
  }
  return parseDuration(input) / 1000;
}

/**
 * @param {number} seconds
 * @param {string | number} input
 * @returns {number}
 */
function secondsInDateRange(seconds, input) {
  if (!Number.isFinite(seconds) || Math.abs(seconds) > MAX_DATE_MS / 1000) {
    throw new Error(`parseDurationSeconds: ${shortInput(input)} is out of range (at most ${MAX_DATE_MS / 1000} s)`);
  }
  return seconds;
}

/**
 * True for a unit-less value that reads as a mistake rather than a duration:
 * a bare number (or numeric string) between 1 and 999 is parsed as
 * milliseconds, so `expiresIn: 3600` would mint a 3.6 s token. Callers in the
 * millisecond-based packages refuse it and ask for a unit (`'1h'`, `'30s'`).
 * `0`, values of 1000 or more, and anything with a unit are not flagged.
 *
 * @param {unknown} input
 * @returns {boolean}
 */
export function isAmbiguousBareMs(input) {
  let n;
  if (typeof input === 'number') {
    n = input;
  } else if (typeof input === 'string' && /^-?\d+(?:\.\d+)?$/.test(input.trim())) {
    n = Number(input.trim());
  } else {
    return false;
  }
  return Number.isFinite(n) && n !== 0 && Math.abs(n) < 1000;
}
