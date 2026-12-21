import { DEFAULT_MAX_TOKEN_SIZE, assertTokenSize as assertSize } from '@exortek/shared/token-size';
import { PasetoError, ErrorCode } from './errors.js';

export { DEFAULT_MAX_TOKEN_SIZE };

/**
 * Throw `TOKEN_TOO_LARGE` when `token` exceeds `max` bytes.
 *
 * @param {string} token
 * @param {number} [max=DEFAULT_MAX_TOKEN_SIZE]
 */
export function assertTokenSize(token, max = DEFAULT_MAX_TOKEN_SIZE) {
  assertSize(
    token,
    max,
    (bytes, limit) =>
      new PasetoError(ErrorCode.TOKEN_TOO_LARGE, `token is ${bytes} bytes, exceeds maxTokenSize=${limit}`),
  );
}
