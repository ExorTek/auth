/**
 * The shared assert factories bound to {@link OAuth2Error} `INVALID_ARGUMENT`,
 * so a caller passing a bad option gets a stable, branchable failure instead of
 * a downstream `TypeError` from deep inside the crypto layer.
 */
import { makeAssertNonEmptyString, makeInvalidArgument, makeParseDuration } from '@exortek/shared/asserts';
import { parseDurationSeconds } from '@exortek/shared/duration';
import { isInteger, isNullish } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from './errors.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const wrap = (message, extra) => new OAuth2Error(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const parseDuration = makeParseDuration(wrap);
const assertNonEmptyString = makeAssertNonEmptyString(wrap);

/**
 * {@link assertNonEmptyString} that hands the value back.
 *
 * @param {unknown} value
 * @param {string} label  identifier used in the error message
 * @returns {string}
 */
export function requireNonEmptyString(value, label) {
  assertNonEmptyString(value, label);
  return /** @type {string} */ (value);
}

/**
 * An optional non-empty string option: `undefined` / `null` give `undefined`
 * (the caller's default applies), anything else must be a non-empty string.
 *
 * @param {unknown} value
 * @param {string} label  identifier used in the error message
 * @returns {string | undefined}
 */
export function optionalNonEmptyString(value, label) {
  return isNullish(value) ? undefined : requireNonEmptyString(value, label);
}

/**
 * @param {unknown} value
 * @param {string} label  identifier used in the error message
 * @param {number} min    inclusive lower bound
 * @returns {number}
 */
export function requireIntegerAtLeast(value, label, min) {
  if (!isInteger(value) || value < min) {
    throw invalidArgument(`${label} must be an integer >= ${min}`);
  }
  return value;
}

/**
 * A clock-skew leeway, in the units `@exortek/jwt` reads it: a number is
 * seconds, a string is a duration. Zero is allowed; a negative or malformed
 * value is refused here instead of at the first token verification.
 *
 * @param {unknown} value
 * @param {string} label  identifier used in the error message
 * @returns {number} seconds
 */
export function parseClockToleranceSeconds(value, label) {
  let seconds;
  try {
    seconds = parseDurationSeconds(/** @type {string | number} */ (value));
  } catch (err) {
    throw invalidArgument(`${label}: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
  }
  if (seconds < 0) {
    throw invalidArgument(`${label} must not be negative; got ${JSON.stringify(value)}`);
  }
  return seconds;
}
