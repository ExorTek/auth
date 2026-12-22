import { invalidArgument } from './guards.js';
import { describeValue } from './describe.js';
import { parseDuration } from '@exortek/shared/duration';
import { isString, isUndefined } from '@exortek/shared/predicates';

/**
 * @param {import('../cipher/seal.js').SealOptions | undefined} options
 * @returns {number} milliseconds
 */
export function resolveTtlMs(options) {
  const given = /** @type {const} */ (['ttl', 'ttlSeconds', 'ttlMs']).filter(name => !isUndefined(options?.[name]));
  if (given.length !== 1) {
    throw invalidArgument(
      `pass exactly one of options.ttl (duration string like '1h'), options.ttlSeconds or options.ttlMs; got ${given.length === 0 ? 'none' : given.join(' and ')}`,
    );
  }
  const name = given[0];
  const value = /** @type {import('../cipher/seal.js').SealOptions} */ (options)[name];
  if (name === 'ttl') {
    return _parseTtl(value);
  }
  if (!Number.isSafeInteger(value) || /** @type {number} */ (value) <= 0) {
    throw invalidArgument(`options.${name} must be a positive integer; got ${describeValue(value)}`);
  }
  return name === 'ttlSeconds' ? /** @type {number} */ (value) * 1000 : /** @type {number} */ (value);
}

// A bare number means seconds to some callers and milliseconds to others, so
// `ttl` only takes strings that name their unit.
const UNITLESS_RE = /^\s*-?[\d.]+\s*$/;

/**
 * @param {unknown} ttl
 * @returns {number} milliseconds
 */
function _parseTtl(ttl) {
  if (!isString(ttl) || UNITLESS_RE.test(ttl)) {
    throw invalidArgument(
      `options.ttl must be a duration string with a unit ('15m', '24h', '7d'); got ${describeValue(ttl)}. For a plain number use options.ttlSeconds or options.ttlMs.`,
    );
  }
  let ms;
  try {
    ms = parseDuration(ttl);
  } catch (cause) {
    throw invalidArgument(`options.ttl string ${JSON.stringify(ttl)} does not parse — use e.g. '15m', '1h', '7d'`, {
      cause,
    });
  }
  if (ttl.includes('.') || !Number.isSafeInteger(ms) || ms <= 0) {
    throw invalidArgument(
      `options.ttl must be a positive whole-number duration; got ${JSON.stringify(ttl)} (write '90m', not '1.5h')`,
    );
  }
  return ms;
}
