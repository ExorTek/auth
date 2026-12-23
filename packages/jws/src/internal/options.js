import { assertOptionalNameList, assertPositiveInt } from './guards.js';

/**
 * The limits and lists of a verify call, type-checked before any work: a
 * string limit would compare as NaN (no cap at all) and a string list would
 * be read one character at a time.
 *
 * @param {{ maxTokenSize?: unknown, knownCriticalHeaders?: unknown }} options
 * @param {string} fnName
 * @param {number} defaultMaxTokenSize
 * @returns {number} the effective `maxTokenSize`
 */
export function readVerifyLimits(options, fnName, defaultMaxTokenSize) {
  const maxTokenSize = options.maxTokenSize ?? defaultMaxTokenSize;
  assertPositiveInt(maxTokenSize, `${fnName}.options.maxTokenSize`);
  assertOptionalNameList(options.knownCriticalHeaders, `${fnName}.options.knownCriticalHeaders`);
  return /** @type {number} */ (maxTokenSize);
}
