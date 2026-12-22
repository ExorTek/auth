/**
 * The shared assert factories bound to {@link OidcError} `INVALID_ARGUMENT`.
 */
import {
  makeAssertNonEmptyString,
  makeAssertObject,
  makeAssertOptionalObject,
  makeInvalidArgument,
} from '@exortek/shared/asserts';

import { ErrorCode, OidcError } from './errors.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const wrap = (message, extra) => new OidcError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertObject = makeAssertObject(wrap);
export const assertOptionalObject = makeAssertOptionalObject(wrap);
export const invalidArgument = makeInvalidArgument(wrap);
