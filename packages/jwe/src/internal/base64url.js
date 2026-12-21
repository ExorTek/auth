/**
 * `base64url` codec — RFC 4648 §5, bound to `JweError`. Only the
 * protected header is JSON-decoded, so a JSON failure is `INVALID_HEADER`.
 */

import { bindBase64url } from '@exortek/shared/base64url';
import { JweError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

export const { encode, encodeJson, decode, decodeJson } = bindBase64url({
  onEncodeError: err => invalidArgument(err.message, { cause: err }),
  onDecodeError: err => new JweError(ErrorCode.INVALID_TOKEN, err.message, { cause: err }),
  onJsonError: err =>
    new JweError(ErrorCode.INVALID_HEADER, `base64url.decodeJson (header): value is not valid JSON — ${err.message}`, {
      cause: err,
    }),
});
