/**
 * Unpadded `base64url` (RFC 4648 §5) — PASETO's payload/footer codec,
 * bound to `PasetoError`.
 */

import { bindBase64url } from '@exortek/shared/base64url';
import { PasetoError, ErrorCode } from './errors.js';

export const { encode, decode } = bindBase64url({
  onEncodeError: err => new PasetoError(ErrorCode.INVALID_ARGUMENT, `base64url: ${err.message}`, { cause: err }),
  onDecodeError: err => new PasetoError(ErrorCode.INVALID_TOKEN, `base64url: ${err.message}`, { cause: err }),
});
