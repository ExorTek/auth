/**
 * Argument guards bound to `UaError` — the package-wide binding of
 * `@exortek/shared/asserts`. Import guards from here, never from the
 * shared module directly.
 */

import {
  makeAssertBoolean,
  makeAssertFunction,
  makeAssertNonEmptyString,
  makeAssertObject,
  makeAssertOptionalNonEmptyString,
  makeAssertOptionalObject,
  makeAssertOptionalString,
  makeInvalidArgument,
} from '@exortek/shared/asserts';
import { UaError, ErrorCode } from '../errors.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const wrap = (message, extra) => new UaError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const assertBoolean = makeAssertBoolean(wrap);
export const assertFunction = makeAssertFunction(wrap);
export const assertNonEmptyString = makeAssertNonEmptyString(wrap);
export const assertObject = makeAssertObject(wrap);
export const assertOptionalNonEmptyString = makeAssertOptionalNonEmptyString(wrap);
export const assertOptionalObject = makeAssertOptionalObject(wrap);
export const assertOptionalString = makeAssertOptionalString(wrap);
