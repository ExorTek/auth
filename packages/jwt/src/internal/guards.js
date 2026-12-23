/**
 * Argument guards bound to `JwtError` — the package-wide binding of
 * `@exortek/shared/asserts`. Import guards from here, never from the
 * shared module directly: every argument-shape failure must throw
 * `JwtError` with `ErrorCode.INVALID_ARGUMENT` so callers get one
 * error class for the whole package.
 */

import {
  makeInvalidArgument,
  makeAssertNonEmptyString,
  makeAssertNonNegativeInt,
  makeAssertPositiveInt,
  makeAssertObject,
  makeAssertString,
} from '@exortek/shared/asserts';
import { isArray, isFunction, isNullish, isString } from '@exortek/shared/predicates';
import { JwtError, ErrorCode } from './errors.js';

/**
 * Bind every guard this package calls to JwtError, so an argument-shape
 * failure anywhere carries one class and one code to branch on.
 *
 * @type {import('@exortek/shared/asserts').WrapFn}
 */
const wrap = (message, extra) => new JwtError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertObject = makeAssertObject(wrap);
export const assertString = makeAssertString(wrap);
export const assertNonNegativeInt = makeAssertNonNegativeInt(wrap);
export const assertPositiveInt = makeAssertPositiveInt(wrap);

/**
 * Refuse a list option that is not an array of strings. A string would
 * otherwise be iterated per character (`'sub'` → `s`, `u`, `b`).
 *
 * @param {unknown} value
 * @param {string} name
 * @returns {asserts value is string[]}
 */
export function assertStringList(value, name) {
  if (!isArray(value) || !value.every(isString)) {
    throw invalidArgument(`${name} must be an array of strings`);
  }
}

/**
 * Refuse an iterable-of-names option given as a string (iterated per
 * character) or as anything that is not an iterable of strings.
 *
 * @param {unknown} value
 * @param {string} name
 * @returns {string[]}
 */
export function toStringList(value, name) {
  const iterable = /** @type {any} */ (value);
  if (isString(value) || isNullish(value) || !isFunction(iterable[Symbol.iterator])) {
    throw invalidArgument(`${name} must be an iterable of strings, not ${isString(value) ? 'a string' : typeof value}`);
  }
  const list = [...iterable];
  assertStringList(list, name);
  return list;
}
