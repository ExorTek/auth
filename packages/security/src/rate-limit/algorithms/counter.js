import { assertKey } from '../options.js';

/**
 * Give back one hit of a window counter: the store's atomic `decr` when it
 * has one, else a read and a write of the count minus one (which can race a
 * concurrent `incr`, as the store's own docs say).
 *
 * @param {import('../index.js').RateLimitStore} store
 * @param {string} key
 * @returns {Promise<void>}
 */
export async function refundHit(store, key) {
  if (store.decr) {
    await store.decr(key);
    return;
  }
  const entry = await store.get(key);
  const count = entry ? Number(entry.count) || 0 : 0;
  if (entry && count > 0) {
    await store.set(key, count - 1, Math.max(1, entry.expiresAt - Date.now()));
  }
}

/**
 * The `refund` method of a window limiter: give back one hit of the window
 * the call falls in, for a request that should not have counted.
 *
 * @param {import('../index.js').RateLimitStore} store
 * @param {(key: string, bucketId: number) => string} keyOf
 * @param {number} windowMs
 * @returns {(input: { key: string }) => Promise<void>}
 */
export function refundCurrentWindow(store, keyOf, windowMs) {
  return async function refund(input) {
    assertKey(input, 'limiter.refund');
    await refundHit(store, keyOf(input.key, Math.floor(Date.now() / windowMs)));
  };
}
