import { BaseError } from '@exortek/shared/errors';

export const ErrorCode = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  FETCH_FAILED: 'FETCH_FAILED',
  KEY_NOT_FOUND: 'KEY_NOT_FOUND',
  /** @deprecated Use `KEY_NOT_FOUND`. Same value; removed in the next major. */
  KID_NOT_FOUND: 'KEY_NOT_FOUND',
  ALG_MISMATCH: 'ALG_MISMATCH',
});

export class JwksError extends BaseError {
  static statuses = {
    [ErrorCode.INVALID_ARGUMENT]: 400,
    [ErrorCode.FETCH_FAILED]: 502,
    [ErrorCode.KEY_NOT_FOUND]: 401,
    [ErrorCode.ALG_MISMATCH]: 401,
  };
  static defaultStatus = 500;
}
