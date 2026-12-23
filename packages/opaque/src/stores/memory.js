/**
 * In-process memory store for opaque tokens.
 *
 * Not cluster-safe: every worker has its own state. Use for dev,
 * single-node deployments, and tests. For multi-worker production use
 * {@link redisStore} or bring your own implementation of the
 * `OpaqueStore` interface (`set` / `get` / `delete`).
 *
 * Records are copied on the way in and out, so a caller mutating what it
 * passed to `set` or got from `get` never changes the stored token. Expired
 * entries are pruned lazily on `get`, plus a background `setInterval` sweep
 * (unref'd so it never blocks process exit). At `maxEntries` expired entries
 * are dropped first; if the store is still full of live tokens, `set` throws
 * `STORE_FULL` instead of silently evicting someone's session.
 */

import { parseDuration } from '@exortek/shared/duration';
import { createBoundedMap } from '@exortek/shared/bounded-map';
import { createSweeper } from '@exortek/shared/sweeper';
import { isInteger } from '@exortek/shared/predicates';
import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/**
 * @typedef {object} MemoryStoreOptions
 * @property {number} [sweepMs=60000]  Interval for the background TTL sweep: an integer of at least 1000.
 * @property {number} [maxEntries=100000]  Live-token cap. A new token beyond it is refused with `STORE_FULL` (a memory store must not grow without bound, and must not drop live tokens to make room).
 */

/**
 * @param {MemoryStoreOptions} [options]
 * @returns {import('../index.js').OpaqueStore & { _size: () => number, _stop: () => void, stop: () => void }}
 *   `_stop` clears the sweep timer; `stop` is the older name for the same function.
 */
export function memoryStore(options = {}) {
  assertKnownOptions(options, 'memoryStore.options', ['sweepMs', 'maxEntries']);
  const { sweepMs = 60000, maxEntries = 100_000 } = options;
  if (!isInteger(sweepMs) || sweepMs < 1000) {
    throw invalidArgument(`memoryStore.options.sweepMs must be an integer >= 1000; got ${String(sweepMs)}`);
  }

  const map = createBoundedMap(
    {
      maxKeys: maxEntries,
      capacityOption: 'maxEntries',
      name: 'opaque memoryStore',
      isExpired: (entry, now) => entry.expiresAt !== null && entry.expiresAt <= now,
    },
    invalidArgument,
  );

  const sweeper = createSweeper(() => map.sweep(), sweepMs);
  sweeper.start();

  return {
    async set(key, value, opts = {}) {
      const expiresAt = opts.expiresIn !== undefined ? Date.now() + parseDuration(opts.expiresIn) : null;
      map.set(key, { value: structuredClone(value), expiresAt });
    },

    async get(key) {
      const entry = map.get(key);
      return entry === undefined ? null : structuredClone(entry.value);
    },

    async delete(key) {
      return map.delete(key);
    },

    _size: () => map.size,
    _stop: sweeper.stop,
    stop: sweeper.stop,
  };
}
