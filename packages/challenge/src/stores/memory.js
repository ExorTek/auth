/**
 * In-process memory store for challenge single-use enforcement.
 *
 * Not cluster-safe: every worker has its own state, so a token accepted
 * on one worker could still be replayed on another. Use for dev,
 * single-node deploys, sticky-session behind an LB, and tests. For
 * multi-worker production, use {@link redisStore} or pass any object
 * exposing `incr(key, ttlMs) → { count }` (e.g.
 * `@exortek/security`'s rate-limit stores).
 *
 * Capacity: a live key is a single-use marker, and dropping it would
 * reopen that token's replay window, so the store never evicts one. When
 * `maxKeys` markers are live, a new `incr` throws a `StoreFullError`
 * (`code: 'STORE_FULL'`) and `verifyChallenge` reports
 * `reason: 'store_full'`. Existing markers keep working. Size `maxKeys` for
 * peak ceremonies per second times the token TTL, rate-limit the endpoints
 * that mint and consume tokens, and use Redis for production.
 *
 * Expired entries are reclaimed when the store is full, on read, and by a
 * `setInterval` sweep (unref'd so it never blocks process exit).
 */

import { createMemoryIncrStore } from '@exortek/shared/incr-store';

import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/**
 * @typedef {object} MemoryStoreOptions
 * @property {number} [maxKeys=10000]   Hard cap on live markers; a new key is refused once it is reached.
 * @property {number} [sweepMs=60000]   Interval for the background TTL sweep.
 */

/**
 * @param {MemoryStoreOptions} [options]
 * @returns {import('./index.js').IncrStore & { _size: () => number, _stop: () => void }}
 */
export function memoryStore(options = {}) {
  assertKnownOptions(options, 'memoryStore.options', ['maxKeys', 'sweepMs']);
  return createMemoryIncrStore(options, invalidArgument);
}
