import { BaseError } from '@exortek/shared/errors';

export const ErrorCode = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  // A Redis store command failed at run time.
  STORE_ERROR: 'STORE_ERROR',
});

export class OpaqueError extends BaseError {
  static statuses = {
    [ErrorCode.INVALID_ARGUMENT]: 400,
    [ErrorCode.STORE_ERROR]: 500,
  };
  static defaultStatus = 500;
}
