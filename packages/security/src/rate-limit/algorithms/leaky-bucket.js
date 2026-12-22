import { assertBucketOptions, namespacePrefix } from '../options.js';
import { createBucketLimiter } from './bucket.js';

/**
 * Leaky-bucket rate limiter.
 *
 * The bucket accumulates requests up to `capacity`. Water leaks out at a
 * constant `leakRate` requests/second — the effective steady-state rate.
 * When the bucket is full, incoming requests are rejected. Unlike
 * token-bucket, there is **no burst tolerance**: outgoing rate is
 * strictly bounded by `leakRate`.
 *
 * Use for traffic shaping and protecting downstream services with a hard
 * throughput ceiling (SMTP relays, upstream APIs with quota-per-second).
 * For user-facing endpoints, prefer `sliding` or `tokenBucket`.
 *
 * @param {import('../index.js').BucketLimiterConfig} config
 * @returns {import('../index.js').Limiter}
 */
export function leakyBucket(config) {
  assertBucketOptions(config, 'leakyBucket');
  const { capacity, leakRate, store } = config;
  const ns = namespacePrefix(config, 'leakyBucket', `${capacity}-${leakRate}`);
  return createBucketLimiter({ kind: 'leakyBucket', capacity, ratePerSec: leakRate, store, ns });
}
