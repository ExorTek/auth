import { isArray, isObject, isString } from '@exortek/shared/predicates';
import { JwsError, ErrorCode } from './errors.js';

/**
 * Read the mandatory `options.alg` allowlist of a verify call.
 *
 * @param {{ alg?: unknown } | undefined} options
 * @param {string} fnName  Calling function, for the message prefix
 * @param {string} [hint]  Optional example appended to the "required" message
 * @returns {string[]}
 */
export function requireAllowlist(options, fnName, hint = '') {
  if (options == null || typeof options !== 'object') {
    throw new JwsError(
      ErrorCode.MISSING_ALG_ALLOWLIST,
      `${fnName}: options.alg is required — pass an explicit allowlist array${hint}`,
    );
  }
  const allow = options.alg;
  if (!isArray(allow) || allow.length === 0 || allow.some(a => !isString(a))) {
    throw new JwsError(
      ErrorCode.MISSING_ALG_ALLOWLIST,
      `${fnName}: options.alg must be a non-empty array of algorithm identifier strings`,
    );
  }
  return /** @type {string[]} */ (allow);
}

/**
 * Check a decoded protected header is an object carrying an `alg` string.
 *
 * @param {unknown} header
 * @param {string} fnName
 */
export function assertHeaderShape(header, fnName) {
  if (!isObject(header)) {
    throw new JwsError(ErrorCode.INVALID_HEADER, `${fnName}: protected header must be a JSON object`);
  }
  if (typeof (/** @type {Record<string, unknown>} */ (header).alg) !== 'string') {
    throw new JwsError(ErrorCode.INVALID_HEADER, `${fnName}: protected header must carry an \`alg\` string`);
  }
}
