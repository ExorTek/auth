import { isArray, isString } from '@exortek/shared/predicates';
import { JweError, ErrorCode } from './errors.js';

/**
 * Validate a mandatory `options.alg` / `options.enc` allowlist.
 *
 * @param {unknown} allowlist
 * @param {string} code    ErrorCode raised when the list is missing or malformed
 * @param {string} label   `'alg'` or `'enc'`
 * @param {string} fnName  Calling function, for the message prefix
 * @returns {string[]}
 */
export function requireAllowlist(allowlist, code, label, fnName) {
  if (!isArray(allowlist) || allowlist.length === 0 || !allowlist.every(isString)) {
    throw new JweError(code, `${fnName} requires a non-empty options.${label} allowlist (string[]).`);
  }
  return /** @type {string[]} */ (allowlist);
}

/**
 * Refuse a header whose `alg` or `enc` is not in the caller's allowlist.
 * Runs before any key is resolved, so a token never picks its own
 * algorithms.
 *
 * @param {Record<string, unknown>} header
 * @param {string[]} algAllowlist
 * @param {string[]} encAllowlist
 * @param {string} label  `'token'` or `'recipient'`, for the message
 */
export function assertAllowed(header, algAllowlist, encAllowlist, label) {
  if (!isString(header.alg) || !algAllowlist.includes(/** @type {string} */ (header.alg))) {
    throw new JweError(
      ErrorCode.ALGORITHM_MISMATCH,
      `${label} "alg" ${JSON.stringify(header.alg)} is not in the allowlist [${algAllowlist.join(', ')}].`,
    );
  }
  if (!isString(header.enc) || !encAllowlist.includes(/** @type {string} */ (header.enc))) {
    throw new JweError(
      ErrorCode.ENCRYPTION_MISMATCH,
      `${label} "enc" ${JSON.stringify(header.enc)} is not in the allowlist [${encAllowlist.join(', ')}].`,
    );
  }
}
