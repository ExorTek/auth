/**
 * In-process memory store for magic links.
 *
 * Not cluster-safe: every worker has its own state. Use for dev,
 * single-node deployments, sticky-session behind an LB, and tests.
 * For multi-worker production use {@link redisStore} or ship your own
 * DB-backed store.
 *
 * Capacity: a pending link (not consumed, not expired) is never evicted, or
 * a flood of requests would delete a victim's link. When `maxRecords` is
 * reached, consumed and expired records are reclaimed first; if every
 * record is still pending, the new record is refused with a `StoreFullError`
 * (`code: 'STORE_FULL'`). Rate counters follow the same rule: a counter past
 * its cap is protected, one under it can be evicted, and a full set of
 * protected counters refuses only the new email. Size `maxRecords` and
 * `maxRateKeys` for your peak request rate, and put an IP rate limit in
 * front of the request endpoint.
 *
 * Records live in the shared record store (indexed by id and email);
 * rate-limit counters delegate to the shared IncrStore.
 */

import { createMemoryRecordStore } from '@exortek/shared/record-store';
import { createMemoryIncrStore } from '@exortek/shared/incr-store';
import { createSweeper } from '@exortek/shared/bounded-map';

import { assertPositiveInt, invalidArgument } from '../internal/guards.js';

/**
 * Records are swept once they expire, and the store holds at most
 * `maxRecords` — a link that is never clicked must not stay in memory
 * forever.
 *
 * @param {{ maxRecords?: number, sweepMs?: number, maxRateKeys?: number }} [options]
 *   `maxRateKeys` caps the per-email rate counters (default 10 000).
 * @returns {import('../index.js').MagicLinkStore & { _size: () => number, _stop: () => void }}
 */
export function memoryStore(options = {}) {
  const { maxRecords = 100_000, sweepMs = 60_000, maxRateKeys = 10_000 } = options;
  assertPositiveInt(maxRecords, 'memoryStore.options.maxRecords');
  assertPositiveInt(sweepMs, 'memoryStore.options.sweepMs');
  const store = createMemoryRecordStore({
    idField: 'id',
    indexField: 'email',
    copyStrategy: 'deep',
    capacity: {
      max: maxRecords,
      name: 'magic-link memoryStore',
      isReclaimable: (record, now) => Boolean(record.consumedAt) || record.expiresAt <= now,
    },
  });
  const incrStore = createMemoryIncrStore({ maxKeys: maxRateKeys }, invalidArgument);
  const sweeper = createSweeper(() => store.sweep((record, now) => record.expiresAt <= now), sweepMs);

  function markConsumed(record, now) {
    if (record.consumedAt) {
      return false;
    }
    record.consumedAt = now;
    return true;
  }

  return {
    put: record => store.put(record),
    getById: id => store.getById(id),
    listByEmail: email => store.listByIndex(email),
    consume: id => store.mutate(id, record => markConsumed(record, Date.now())),

    async revokeByEmail(email) {
      const now = Date.now();
      return store.mutateByIndex(email, record => markConsumed(record, now));
    },

    async incrRate(email, ttlMs, hint) {
      return incrStore.incr(email, ttlMs, hint);
    },

    _size: () => store._size(),
    _stop: () => {
      sweeper.stop();
      incrStore._stop();
    },
  };
}
