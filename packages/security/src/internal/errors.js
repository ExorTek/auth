import { BaseError } from '@exortek/shared/errors';

export const ErrorCode = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
  PATH_TRAVERSAL: 'PATH_TRAVERSAL',
  BODY_TOO_LARGE: 'BODY_TOO_LARGE',
  REQUEST_TIMEOUT: 'REQUEST_TIMEOUT',
  // A Redis store command failed at run time.
  STORE_ERROR: 'STORE_ERROR',
});

/**
 * Every recoverable failure raised by this package. Carries a stable
 * `code` (from {@link ErrorCode}) and an HTTP `status` (400, or 500 for
 * `STORE_ERROR`, unless overridden via `options.status`).
 */
export class SecurityError extends BaseError {
  static statuses = {
    [ErrorCode.STORE_ERROR]: 500,
  };
  static defaultStatus = 400;
}
