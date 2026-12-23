import { isFunction } from '@exortek/shared/predicates';

import { parseDuration } from '../duration.js';
import { assertLimiterOptions, assertKey, namespacePrefix } from '../options.js';
import { refundHit } from './counter.js';

/**
 * Interpolated sliding-window rate limiter.
 *
 * Approximates a true sliding window using two fixed buckets — the current
 * window's counter plus a weighted slice of the previous window's counter,
 * where the weight is the fraction of the previous window still overlapping
 * with "now". This costs the same as fixed (~1 write) but eliminates the
 * boundary burst that plagues fixed windows.
 *
 * Accuracy: ~1% off ground truth in the worst case (Cloudflare / Kong /
 * Envoy all ship this variant as their default). For strict per-user API
 * quotas this is normally within a few requests of the true count.
 *
 * @param {import('../index.js').WindowLimiterConfig} config
 * @returns {import('../index.js').Limiter}
 */
export function sliding(config) {
  assertLimiterOptions(config, 'sliding');
  const windowMs = parseDuration(config.window);
  const limit = config.requests;
  const store = config.store;
  const ns = namespacePrefix(config, 'sliding', `s${limit}-${windowMs}`);
  const quota = { limit, window: windowMs / 1000 };

  const keyOf = (/** @type {string} */ key, /** @type {number} */ bucketId) => `s:${ns}${key}:${bucketId}`;

  return {
    namespace: ns,
    // Forget the key's hits: the current window and the previous one, whose
    // weighted share still counts.
    async reset(input) {
      assertKey(input, 'limiter.reset');
      const bucketId = Math.floor(Date.now() / windowMs);
      await Promise.all([store.delete(keyOf(input.key, bucketId)), store.delete(keyOf(input.key, bucketId - 1))]);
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
      const currentBucket = Math.floor(now / windowMs);
      const previousBucket = currentBucket - 1;
      const positionInWindow = (now % windowMs) / windowMs; // 0..1

      const currentKey = keyOf(key, currentBucket);
      const previousKey = keyOf(key, previousBucket);

      // Tentatively count the new request in the current bucket. If it
      // exceeds the interpolated limit, roll back so the counter doesn't
      // drift on rejection-heavy traffic.
      // Sent together: one round trip to a networked store instead of two.
      // Not one script, which would need both keys in one Redis Cluster slot.
      const [current, previous] = await Promise.all([
        store.incr(currentKey, windowMs * 2, { limit }),
        store.get(previousKey),
      ]);
      // `store.get` preserves the raw wire type — sliding stores its
      // count via `incr` (integer), but the Redis adapter returns it
      // as a string on the wire. Coerce explicitly for the arithmetic
      // below.
      const previousCount = previous ? Number(previous.count) || 0 : 0;

      const interpolated = current.count + previousCount * (1 - positionInWindow);

      if (interpolated > limit) {
        // Roll back the tentative increment so future checks report the
        // correct remaining count. Prefer the store's atomic `decr` — the
        // read-modify-write `set` fallback can race a concurrent `incr`
        // and overwrite it, silently under-counting the window.
        // `protect`: the rolled-back count is within the limit, so only the
        // hint tells a bounded store not to evict a throttled key.
        // `protectKey`: a non-zero previous bucket is part of what throttles
        // this caller; evicting it would hand back its weighted share early.
        // Carried on the rollback so it costs no extra round trip and never
        // rewrites that bucket's count or TTL.
        const hint = previousCount > 0 ? { protect: true, protectKey: previousKey } : { protect: true };
        if (isFunction(store.decr)) {
          await store.decr(currentKey, hint);
        } else {
          await store.set(currentKey, current.count - 1, Math.max(1, current.expiresAt - now), hint);
        }
        const waitMs = slidingWaitMs(current.count - 1, previousCount, positionInWindow, limit, windowMs);
        return {
          allowed: false,
          remaining: 0,
          ...quota,
          reset: new Date(now + waitMs),
          retryAfter: Math.max(1, Math.ceil(waitMs / 1000)),
        };
      }

      return {
        allowed: true,
        remaining: Math.max(0, Math.floor(limit - interpolated)),
        ...quota,
        reset: new Date(now + Math.ceil(windowMs * (1 - positionInWindow))),
        retryAfter: null,
      };
    },
  };
}

/**
 * Milliseconds until a denied caller's next request is allowed, given the
 * counts left after the roll-back. `Retry-After` and `reset` are both taken
 * from it, so a client that waits as told is admitted on its next try.
 *
 * - The current window has room (`current + 1 <= limit`): only the weighted
 *   share of the previous window blocks, and it shrinks as the window slides;
 *   the request fits once `current + 1 + previous × (1 − pos) <= limit`.
 * - The current window is full: nothing decays until it ends, and its hits
 *   then weigh in as the previous window; the request fits once
 *   `1 + current × (1 − pos) <= limit` in the next window.
 *
 * @param {number} current  hits in the current window, without the denied one
 * @param {number} previous hits in the previous window
 * @param {number} pos      position in the current window, 0..1
 * @param {number} limit
 * @param {number} windowMs
 * @returns {number}
 */
function slidingWaitMs(current, previous, pos, limit, windowMs) {
  let wait;
  if (current + 1 <= limit) {
    const fitsAt = previous > 0 ? 1 - (limit - current - 1) / previous : pos;
    wait = Math.max(0, fitsAt - pos) * windowMs;
  } else {
    wait = (1 - pos) * windowMs + Math.max(0, 1 - (limit - 1) / current) * windowMs;
  }
  // One millisecond over the exact point keeps float rounding on the right side.
  return Math.ceil(wait) + 1;
}
