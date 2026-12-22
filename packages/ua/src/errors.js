/**
 * Stable machine-readable codes for every programmer-error failure that
 * `@exortek/ua` can raise. Branch on `code`, never on the message.
 *
 * The User-Agent string and the request headers are untrusted input, not
 * programmer errors: a missing or odd value never throws.
 */
import { BaseError } from '@exortek/shared/errors';

export const ErrorCode = Object.freeze({
  INVALID_ARGUMENT: 'INVALID_ARGUMENT',
});

/**
 * Every failure raised by this package. Carries a stable `code` (from
 * {@link ErrorCode}) and a `status` — the HTTP response status a
 * middleware layer would use when translating the error.
 */
export class UaError extends BaseError {
  static statuses = {
    [ErrorCode.INVALID_ARGUMENT]: 400,
  };
  static defaultStatus = 500;
}
