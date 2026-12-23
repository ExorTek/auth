import { parseDuration } from '../duration.js';
import { assertLimiterOptions, assertKey, namespacePrefix } from '../options.js';
import { refundHit } from './counter.js';

/**
 * Fixed-window rate limiter.
 *
 * Every window boundary resets the counter to zero. Cheap (one INCR per
 * request) but permits burst at boundary edges — a caller can spend the
 * whole budget in the last second of one window and the whole budget in
 * the first second of the next. Prefer sliding for user-facing APIs; fixed
 * is fine for "cheap-and-lax" scenarios like debounce or dedup.
 *
 * @param {import('../index.js').WindowLimiterConfig} config
 * @returns {import('../index.js').Limiter}
 */
export function fixed(config) {
  assertLimiterOptions(config, 'fixed');
  const windowMs = parseDuration(config.window);
  const limit = config.requests;
  const store = config.store;
  const ns = namespacePrefix(config, 'fixed', `f${limit}-${windowMs}`);
  // Reported on every result so header presets can state the quota.
  const quota = { limit, window: windowMs / 1000 };

  const keyOf = (/** @type {string} */ key, /** @type {number} */ bucketId) => `f:${ns}${key}:${bucketId}`;

  return {
    namespace: ns,
    // Forget the key's hits in the current window (a correct password, say).
    async reset(input) {
      assertKey(input, 'limiter.reset');
      await store.delete(keyOf(input.key, Math.floor(Date.now() / windowMs)));
    },
    // Give back one hit, for a request that should not have counted.
    async refund(input) {
      assertKey(input, 'limiter.refund');
      await refundHit(store, keyOf(input.key, Math.floor(Date.now() / windowMs)));
    },
    async check(input) {
      assertKey(input);
      const { key } = input;
      const now = Date.now();
      const bucketId = Math.floor(now / windowMs);
      const storeKey = keyOf(key, bucketId);
      const { count } = await store.incr(storeKey, windowMs, { limit });
      // The budget returns when the bucket id changes, not when the store
      // entry (first hit + windowMs) expires.
      const endsAt = (bucketId + 1) * windowMs;

      const remaining = Math.max(0, limit - count);
      const reset = new Date(endsAt);

      if (count > limit) {
        return {
          allowed: false,
          remaining: 0,
          ...quota,
          reset,
          retryAfter: Math.max(1, Math.ceil((endsAt - now) / 1000)),
        };
      }

      return { allowed: true, remaining, ...quota, reset, retryAfter: null };
    },
  };
}
