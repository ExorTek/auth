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
 * Two indexes: `byId` (Map of id → record) is the primary lookup;
 * `byEmail` (Map of email → Set<id>) powers `listByEmail` and
 * `revokeByEmail`. Rate-limit counters delegate to the shared
 * IncrStore from `@exortek/shared/incr-store`.
 */

import { createMemoryRecordStore } from '@exortek/shared/record-store';
import { createMemoryIncrStore } from '@exortek/shared/incr-store';
import { StoreFullError, STORE_FULL } from '@exortek/shared/bounded-map';
import { isFunction } from '@exortek/shared/predicates';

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
  });
  const incrStore = createMemoryIncrStore({ maxKeys: maxRateKeys }, invalidArgument);
  let lastFullSweep = 0;

  function drop(id) {
    const record = store.byId.get(id);
    store.byId.delete(id);
    const set = record ? store.byIndex.get(record.email) : undefined;
    set?.delete(id);
    if (set?.size === 0) {
      store.byIndex.delete(record.email);
    }
  }

  function isReclaimable(record, now) {
    return Boolean(record.consumedAt) || record.expiresAt <= now;
  }

  // Free every consumed or expired record. At most once a second, so a
  // flood against a full store cannot turn each request into an O(n) scan.
  function makeRoom() {
    if (store.byId.size < maxRecords) {
      return;
    }
    const now = Date.now();
    if (now - lastFullSweep >= 1000) {
      lastFullSweep = now;
      for (const [id, record] of store.byId) {
        if (isReclaimable(record, now)) {
          drop(id);
        }
      }
    }
    if (store.byId.size >= maxRecords) {
      throw new StoreFullError(
        STORE_FULL,
        `magic-link memoryStore: all ${maxRecords} records are pending — refusing the new link (raise maxRecords or use a shared store)`,
        { details: { maxRecords } },
      );
    }
  }

  const timer = setInterval(() => {
    const now = Date.now();
    for (const [id, record] of store.byId) {
      if (record.expiresAt <= now) {
        drop(id);
      }
    }
  }, sweepMs);
  if (isFunction(timer.unref)) {
    timer.unref();
  }

  return {
    async put(record) {
      if (!store.byId.has(record.id)) {
        makeRoom();
      }
      await store.put(record);
    },
    getById: id => store.getById(id),
    listByEmail: email => store.listByIndex(email),

    async consume(id) {
      const existing = store.byId.get(id);
      if (!existing || existing.consumedAt) {
        return false;
      }
      existing.consumedAt = Date.now();
      return true;
    },

    async revokeByEmail(email) {
      const set = store.byIndex.get(email);
      if (!set) {
        return 0;
      }
      const now = Date.now();
      let count = 0;
      for (const id of set) {
        const record = store.byId.get(id);
        if (record && !record.consumedAt) {
          record.consumedAt = now;
          count += 1;
        }
      }
      return count;
    },

    async incrRate(email, ttlMs, hint) {
      return incrStore.incr(email, ttlMs, hint);
    },

    _size: () => store._size(),
    _stop: () => {
      clearInterval(timer);
      incrStore._stop();
    },
  };
}
