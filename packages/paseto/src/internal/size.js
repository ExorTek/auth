import { DEFAULT_MAX_TOKEN_SIZE, assertTokenSize as assertSize } from '@exortek/shared/token-size';
import { PasetoError, ErrorCode } from './errors.js';
import { assertNonNegativeInt } from './guards.js';

export { DEFAULT_MAX_TOKEN_SIZE };

/**
 * Throw `TOKEN_TOO_LARGE` when `token` exceeds `max` bytes. A `max` that is
 * not a non-negative safe integer (a string such as `'8kb'`, `NaN`) would
 * switch the cap off, so it is refused with `INVALID_ARGUMENT`.
 *
 * @param {string} token
 * @param {unknown} max      `options.maxTokenSize`; `undefined` → the default
 * @param {string} fnName    e.g. `'decrypt'`
 */
export function assertTokenSize(token, max, fnName) {
  if (max === undefined) {
    max = DEFAULT_MAX_TOKEN_SIZE;
  } else {
    assertNonNegativeInt(max, `${fnName}.options.maxTokenSize`);
  }
  assertSize(
    token,
    /** @type {number} */ (max),
    (bytes, limit) =>
      new PasetoError(ErrorCode.TOKEN_TOO_LARGE, `token is ${bytes} bytes, exceeds maxTokenSize=${limit}`),
  );
}
