/**
 * `base64url` codec bound to `JwtError`. `decodeJson(text, part)` takes
 * `'header'` or `'payload'` and fails with the matching code; a bare
 * segment fails with `INVALID_TOKEN`.
 */

import { bindBase64url } from '@exortek/shared/base64url';
import { JwtError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

/**
 * @param {Error} err
 * @param {string} [part]
 */
const partError = (err, part) =>
  new JwtError(part === 'payload' ? ErrorCode.INVALID_PAYLOAD : ErrorCode.INVALID_HEADER, `${part}: ${err.message}`, {
    cause: err,
  });

export const { encode, encodeJson, decode, decodeJson } = bindBase64url({
  onEncodeError: err => invalidArgument(err.message, { cause: err }),
  onDecodeError: (err, part) =>
    part ? partError(err, part) : new JwtError(ErrorCode.INVALID_TOKEN, err.message, { cause: err }),
  onJsonError: partError,
});
