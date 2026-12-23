/**
 * Argument guards bound to `JwsError` — the package-wide binding of
 * `@exortek/shared/asserts`. Import guards from here, never from the
 * shared module directly: every argument-shape failure must throw
 * `JwsError` with `ErrorCode.INVALID_ARGUMENT` so callers get one
 * error class for the whole package.
 */

import {
  makeInvalidArgument,
  makeAssertObject,
  makeAssertNonEmptyString,
  makeAssertPositiveInt,
} from '@exortek/shared/asserts';
import { isFunction, isString } from '@exortek/shared/predicates';
import { JwsError, ErrorCode } from './errors.js';

/**
 * Bind every guard this package calls to JwsError, so an argument-shape
 * failure anywhere carries one class and one code to branch on.
 *
 * @type {import('@exortek/shared/asserts').WrapFn}
 */
const wrap = (message, extra) => new JwsError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const assertObject = makeAssertObject(wrap);
export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertPositiveInt = makeAssertPositiveInt(wrap);

/**
 * An optional list of header names (`knownCriticalHeaders`): any iterable of
 * strings except a string itself, which would be read one character at a time.
 *
 * @param {unknown} value
 * @param {string} name
 */
export function assertOptionalNameList(value, name) {
  if (value === undefined) {
    return;
  }
  const iterable =
    value !== null && typeof value === 'object' && isFunction(/** @type {any} */ (value)[Symbol.iterator]);
  if (!iterable || [.../** @type {Iterable<unknown>} */ (value)].some(item => !isString(item))) {
    throw invalidArgument(`${name} must be an array (or other iterable) of header names`);
  }
}
