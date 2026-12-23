/**
 * Argument guards bound to `MagicLinkError` — the package-wide binding
 * of `@exortek/shared/asserts`.
 */

import {
  makeInvalidArgument,
  makeAssertNonEmptyString,
  makeAssertPositiveInt,
  makeAssertStore,
  makeParseDuration,
  makeAssertKnownOptions,
} from '@exortek/shared/asserts';
import { makeCoerceSecret } from '@exortek/shared/secret';
import { MagicLinkError, ErrorCode } from '../errors.js';

/**
 * Bind every guard this package calls to MagicLinkError, so an argument-shape
 * failure anywhere carries one class and one code to branch on.
 *
 * @type {import('@exortek/shared/asserts').WrapFn}
 */
const wrap = (message, extra) => new MagicLinkError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const assertKnownOptions = makeAssertKnownOptions(wrap);
export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertPositiveInt = makeAssertPositiveInt(wrap);
export const assertStore = makeAssertStore(wrap);
export const parseDuration = makeParseDuration(wrap);

/**
 * Secret coercion bound to MagicLinkError: a short secret raises `INVALID_SECRET`,
 * a value of the wrong type raises `INVALID_ARGUMENT`.
 */
export const coerceSecret = makeCoerceSecret({
  tooShort: message => new MagicLinkError(ErrorCode.INVALID_SECRET, message),
  wrongType: message => wrap(message),
});
