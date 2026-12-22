import { makeInvalidArgument } from '@exortek/shared/asserts';

// `ua` has no typed error class: a bad option is a plain TypeError.
export const invalidArgument = makeInvalidArgument(message => new TypeError(message));
