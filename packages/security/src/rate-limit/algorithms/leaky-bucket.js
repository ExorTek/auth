import { assertBucketOptions, namespacePrefix } from '../options.js';
import { createBucketLimiter } from './bucket.js';

/**
 * Leaky-bucket rate limiter.
 *
 * The `tokenBucket` policy, expressed as a fill level. Each request adds one
 * unit to a bucket of `capacity`; the level drains at `leakRate` units per
 * second; a request that would overflow is rejected.
 *
 * Admission is the same as `tokenBucket`: an idle caller can send a burst of
 * `capacity` requests, then drops to `leakRate` requests per second. Nothing is
 * queued or delayed, so this does not shape traffic. For a smaller burst,
 * lower `capacity`.
 *
 * @param {import('../index.js').BucketLimiterConfig} config
 * @returns {import('../index.js').Limiter}
 */
export function leakyBucket(config) {
  assertBucketOptions(config, 'leakyBucket');
  const { capacity, leakRate, store } = config;
  const ns = namespacePrefix(config, 'leakyBucket', `lb${capacity}-${leakRate}`);
  return createBucketLimiter({
    kind: 'leakyBucket',
    capacity,
    ratePerSec: /** @type {number} */ (leakRate),
    store,
    ns,
  });
}
