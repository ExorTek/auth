/**
 * Seconds-returning duration parser — typed adapter over
 * `@exortek/shared/duration`. Bare numbers and numeric strings are seconds;
 * unit suffixes are parsed and divided by 1000. Failures surface as typed
 * {@link ErrorCode.INVALID_ARGUMENT}.
 */

import { parseDurationSeconds as sharedParseDurationSeconds } from '@exortek/shared/duration';

import { invalidArgument } from './guards.js';

/**
 * @param {string | number} input
 * @returns {number} seconds (may be fractional if `ms` used)
 */
export function parseDurationSeconds(input) {
  try {
    return sharedParseDurationSeconds(input);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}
