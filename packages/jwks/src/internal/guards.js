import {
  makeAssertFunction,
  makeAssertNonEmptyString,
  makeAssertNonNegativeInt,
  makeAssertObject,
  makeAssertPositiveInt,
  makeInvalidArgument,
} from '@exortek/shared/asserts';
import { parseDuration } from '@exortek/shared/duration';
import { JwksError, ErrorCode } from '../errors.js';

/**
 * Bind every guard this package calls to JwksError, so an argument-shape
 * failure anywhere carries one class and one code to branch on.
 *
 * @type {import('@exortek/shared/asserts').WrapFn}
 */
const wrap = (message, extra) => new JwksError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const assertFunction = makeAssertFunction(wrap);
export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertObject = makeAssertObject(wrap);
export const invalidArgument = makeInvalidArgument(wrap);
export const assertNonNegativeInt = makeAssertNonNegativeInt(wrap);
export const assertPositiveInt = makeAssertPositiveInt(wrap);

/**
 * Parse a duration option (`'10m'`, or a number of milliseconds) that must
 * be non-negative. A value the parser refuses, `NaN` or a negative duration
 * is an `INVALID_ARGUMENT`, never a comparison against `NaN` that switches
 * the bound off.
 *
 * @param {unknown} value
 * @param {string} name
 * @returns {number} milliseconds
 */
export function parseNonNegativeDuration(value, name) {
  let ms;
  try {
    ms = parseDuration(/** @type {string | number} */ (value));
  } catch (cause) {
    throw invalidArgument(`${name} must be a duration (e.g. '10m' or a number of milliseconds)`, { cause });
  }
  if (!(ms >= 0)) {
    throw invalidArgument(`${name} must be a non-negative duration`);
  }
  return ms;
}
