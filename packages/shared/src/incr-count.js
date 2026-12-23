/**
 * The reply contract of an IncrStore (`incr(key, ttlMs) → { count }`), checked
 * where a package reads it.
 *
 * A replay guard compares the count with 1. A store that answers in another
 * shape (a bare number, a `[count, ttl]` pair, a raw Redis client) leaves
 * `count` undefined, and every comparison with it is false: the guard lets
 * every replay through without a word. Reading the count through
 * {@link readIncrCount} turns that into an error the caller sees.
 */

import { isArray, isInteger, isObject } from './predicates.js';

/**
 * @param {unknown} value
 * @returns {string}
 */
function describe(value) {
  if (value === null) {
    return 'null';
  }
  if (isArray(value)) {
    return 'an array';
  }
  if (isObject(value)) {
    const count = value.count;
    return `{ count: ${typeof count === 'number' ? count : typeof count} }`;
  }
  return typeof value === 'number' ? `the number ${value}` : typeof value;
}

/**
 * The `count` of an IncrStore reply, or the error `makeError` builds when the
 * reply is not `{ count: <positive integer> }`.
 *
 * @param {unknown} res  What `store.incr` resolved to.
 * @param {string} name  Names the store call in the message, e.g. `'verifyTotp.options.replay.store.incr'`.
 * @param {(message: string) => Error} makeError  Builds (never throws) the caller's error.
 * @returns {number}  An integer ≥ 1.
 */
export function readIncrCount(res, name, makeError) {
  const count = isObject(res) ? res.count : undefined;
  if (!isInteger(count) || count < 1) {
    throw makeError(`${name} must resolve to { count: <positive integer> }; got ${describe(res)}`);
  }
  return count;
}
