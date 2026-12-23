/**
 * Argument guards bound to `ChallengeError` — the package-wide binding
 * of `@exortek/shared/asserts`. Import guards from here, never from the
 * shared module directly: every argument-shape failure must throw
 * `ChallengeError` with `ErrorCode.INVALID_ARGUMENT` so callers get one
 * error class for the whole package.
 */

import {
  makeInvalidArgument,
  makeAssertOptionalString,
  makeAssertOptionalNonEmptyString,
  makeAssertStore,
  makeParseDuration,
  makeAssertKnownOptions,
} from '@exortek/shared/asserts';
import { isArray } from '@exortek/shared/predicates';
import { makeCoerceSecret } from '@exortek/shared/secret';
import { ChallengeError, ErrorCode } from '../errors.js';

/**
 * Bind every guard this package calls to ChallengeError, so an argument-shape
 * failure anywhere carries one class and one code to branch on.
 *
 * @type {import('@exortek/shared/asserts').WrapFn}
 */
const wrap = (message, extra) => new ChallengeError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const invalidArgument = makeInvalidArgument(wrap);
export const assertKnownOptions = makeAssertKnownOptions(wrap);
export const assertOptionalString = makeAssertOptionalString(wrap);
export const assertOptionalNonEmptyString = makeAssertOptionalNonEmptyString(wrap);
export const assertStore = makeAssertStore(wrap);
export const parseDuration = makeParseDuration(wrap);

/**
 * Secret coercion bound to ChallengeError: a short secret raises `INVALID_SECRET`,
 * a value of the wrong type raises `INVALID_ARGUMENT`.
 */
const coerceSecret = makeCoerceSecret({
  tooShort: message => new ChallengeError(ErrorCode.INVALID_SECRET, message),
  wrongType: message => wrap(message),
  hint: "Generate one with: node -e \"console.log(require('crypto').randomBytes(32).toString('base64url'))\"",
});

/**
 * Coerce `secret` (one secret, or `[newest, …older]` for rotation) into a
 * non-empty list of Buffers. Every entry is validated, so a bad older secret
 * fails on the first call rather than on the first old token.
 *
 * @param {unknown} input
 * @param {string} name
 * @returns {Buffer[]}
 */
export function coerceSecrets(input, name) {
  if (!isArray(input)) {
    return [coerceSecret(input, name)];
  }
  if (input.length === 0) {
    throw invalidArgument(`${name} must include at least one entry`);
  }
  return Array.from(input, (entry, i) => coerceSecret(entry, `${name}[${i}]`));
}
