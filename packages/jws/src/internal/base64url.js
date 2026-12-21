/**
 * `base64url` codec — RFC 4648 §5, bound to `JwsError`. A header or
 * payload that fails to decode or parse carries the code for its part;
 * a bare segment (signature) is `INVALID_TOKEN`.
 */

import { bindBase64url } from '@exortek/shared/base64url';
import { JwsError, ErrorCode } from './errors.js';
import { invalidArgument } from './guards.js';

export const { encode, encodeJson, decode, decodeJson } = bindBase64url({
  onEncodeError: err => invalidArgument(err.message, { cause: err }),
  onDecodeError: err => new JwsError(ErrorCode.INVALID_TOKEN, err.message, { cause: err }),
  onJsonError: (err, context = 'header') =>
    new JwsError(
      context === 'header' ? ErrorCode.INVALID_HEADER : ErrorCode.INVALID_PAYLOAD,
      `base64url.decodeJson (${context}): value is not valid JSON — ${err.message}`,
      { cause: err },
    ),
});
