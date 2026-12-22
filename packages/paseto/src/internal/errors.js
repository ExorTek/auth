/**
 * Stable machine-readable codes for every failure that `@exortek/paseto`
 * can raise. Branch on `code`, never on the message.
 */
import { BaseError } from '@exortek/shared/errors';

export const ErrorCode = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  INVALID_TOKEN: 'INVALID_TOKEN',
  INVALID_KEY: 'INVALID_KEY',
  // A key of the wrong version/purpose (or a bare buffer) for the operation.
  INVALID_KEY_PURPOSE: 'INVALID_KEY_PURPOSE',
  UNSUPPORTED_VERSION: 'UNSUPPORTED_VERSION',
  TOKEN_TOO_LARGE: 'TOKEN_TOO_LARGE',
  DECRYPTION_FAILED: 'DECRYPTION_FAILED',
  INVALID_SIGNATURE: 'INVALID_SIGNATURE',
  /** @deprecated Use `INVALID_SIGNATURE`. Same value; removed in the next major. */
  SIGNATURE_INVALID: 'INVALID_SIGNATURE',
  TOKEN_EXPIRED: 'TOKEN_EXPIRED',
  TOKEN_NOT_YET_VALID: 'TOKEN_NOT_YET_VALID',
  /** @deprecated Use `TOKEN_NOT_YET_VALID`. Same value; removed in the next major. */
  NOT_YET_VALID: 'TOKEN_NOT_YET_VALID',
  INVALID_ISSUER: 'INVALID_ISSUER',
  INVALID_AUDIENCE: 'INVALID_AUDIENCE',
  INVALID_SUBJECT: 'INVALID_SUBJECT',
  CLAIM_MISMATCH: 'CLAIM_MISMATCH',
  // token-pair
  STORE_ERROR: 'STORE_ERROR',
  REVOKED: 'REVOKED',
  REFRESH_REUSED: 'REFRESH_REUSED',
});

/**
 * Every recoverable failure raised by this package. Carries a stable
 * `code` (from {@link ErrorCode}) and a `status` — the HTTP response
 * status a middleware layer would use when translating the error.
 */
export class PasetoError extends BaseError {
  static statuses = {
    [ErrorCode.INVALID_ARGUMENT]: 400,
    [ErrorCode.UNSUPPORTED_VERSION]: 400,
    [ErrorCode.INVALID_TOKEN]: 401,
    [ErrorCode.INVALID_KEY]: 401,
    [ErrorCode.INVALID_KEY_PURPOSE]: 500,
    [ErrorCode.TOKEN_TOO_LARGE]: 413,
    [ErrorCode.DECRYPTION_FAILED]: 401,
    [ErrorCode.INVALID_SIGNATURE]: 401,
    [ErrorCode.TOKEN_EXPIRED]: 401,
    [ErrorCode.TOKEN_NOT_YET_VALID]: 401,
    [ErrorCode.INVALID_ISSUER]: 401,
    [ErrorCode.INVALID_AUDIENCE]: 401,
    [ErrorCode.INVALID_SUBJECT]: 401,
    [ErrorCode.CLAIM_MISMATCH]: 401,
    [ErrorCode.REVOKED]: 401,
    [ErrorCode.REFRESH_REUSED]: 401,
    [ErrorCode.STORE_ERROR]: 500,
  };
  static defaultStatus = 500;
}
