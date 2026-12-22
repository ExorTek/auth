import { makeInvalidArgument } from '@exortek/shared/asserts';
import { PasskeyError, ErrorCode } from '../errors.js';

/**
 * @param {string} code  one of {@link ErrorCode}
 * @returns {(message: string, extra?: { cause?: unknown }) => PasskeyError}
 */
const bind = code => (message, extra) => new PasskeyError(code, message, extra);

export const invalidArgument = makeInvalidArgument(bind(ErrorCode.INVALID_ARGUMENT));
export const attestationInvalid = bind(ErrorCode.ATTESTATION_INVALID);
