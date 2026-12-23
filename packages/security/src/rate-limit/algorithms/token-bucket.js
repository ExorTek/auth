import { assertBucketOptions, namespacePrefix } from '../options.js';
import { createBucketLimiter } from './bucket.js';

/**
 * Token-bucket rate limiter.
 *
 * A bucket of `capacity` tokens refills at `refillRate` tokens per second.
 * Every request consumes one token; if the bucket is empty, the request is
 * rejected. Allows *controlled burst* — an idle caller accumulates a full
 * bucket and can spend it at once, then drops to the steady rate.
 *
 * @param {import('../index.js').BucketLimiterConfig} config
 * @returns {import('../index.js').Limiter}
 */
export function tokenBucket(config) {
  assertBucketOptions(config, 'tokenBucket');
  const { capacity, refillRate, store } = config;
  const ns = namespacePrefix(config, 'tokenBucket', `tb${capacity}-${refillRate}`);
  return createBucketLimiter({
    kind: 'tokenBucket',
    capacity,
    ratePerSec: /** @type {number} */ (refillRate),
    store,
    ns,
  });
}
