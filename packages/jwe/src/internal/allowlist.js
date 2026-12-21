import { isArray, isString } from '@exortek/shared/predicates';
import { JweError } from './errors.js';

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
