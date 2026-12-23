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
 * its cap is protected, one under it can be evicted (the least used first),
 * and a full set of protected counters refuses only the new email. Under key
 * pressure the per-email cap is best effort: enough filler addresses can
 * still push out a counter that has not passed its cap. Size `maxRecords` and
 * `maxRateKeys` for your peak request rate, and put an IP rate limit in
 * front of the request endpoint.
 *
 * Records live in the shared record store (indexed by id and email);
 * rate-limit counters delegate to the shared IncrStore.
 */

import { createMemoryRecordStore } from '@exortek/shared/record-store';
import { createMemoryIncrStore } from '@exortek/shared/incr-store';
import { createSweeper } from '@exortek/shared/sweeper';
import { isInteger, isObject, isString } from '@exortek/shared/predicates';

import { assertKnownOptions, assertPositiveInt, invalidArgument } from '../internal/guards.js';

const NO_EXPIRY_TTL_MS = 60_000;

/**
 * Records are swept once they expire, and the store holds at most
 * `maxRecords` — a link that is never clicked must not stay in memory
 * forever.
 *
 * @param {{ maxRecords?: number, sweepMs?: number, maxRateKeys?: number }} [options]
 *   `maxRateKeys` caps the per-email rate counters (default: `maxRecords`);
 *   `sweepMs` is an integer of at least 1000 (default 60000).
 * @returns {import('../index.js').MagicLinkStore & { _size: () => number, _stop: () => void }}
 */
export function memoryStore(options = {}) {
  assertKnownOptions(options, 'memoryStore.options', ['maxRecords', 'sweepMs', 'maxRateKeys']);
  const { maxRecords = 100_000, sweepMs = 60_000 } = options;
  const maxRateKeys = options.maxRateKeys ?? maxRecords;
  assertPositiveInt(maxRecords, 'memoryStore.options.maxRecords');
  if (!isInteger(sweepMs) || sweepMs < 1000) {
    throw invalidArgument(`memoryStore.options.sweepMs must be an integer >= 1000; got ${String(sweepMs)}`);
  }
  const store = createMemoryRecordStore({
    idField: 'id',
    indexField: 'email',
    copyStrategy: 'deep',
    capacity: {
      max: maxRecords,
      name: 'magic-link memoryStore',
      isReclaimable: (record, now) => Boolean(record.consumedAt) || isExpired(record, now),
    },
  });
  // A record without `expiresAt` gets the same 60 s the Redis store gives it.
  const deadlines = new WeakMap();
  const incrStore = createMemoryIncrStore({ maxKeys: maxRateKeys }, invalidArgument);
  const sweeper = createSweeper(() => store.sweep(isExpired), sweepMs);
  sweeper.start();

  function isExpired(/** @type {any} */ record, /** @type {number} */ now) {
    if (record.expiresAt !== undefined) {
      return record.expiresAt <= now;
    }
    return deadlines.get(record) <= now;
  }

  function markConsumed(/** @type {any} */ record, /** @type {number} */ now) {
    if (record.consumedAt) {
      return false;
    }
    record.consumedAt = now;
    return true;
  }

  return {
    async put(record) {
      if (!isObject(record) || !isString(record.id)) {
        throw invalidArgument('memoryStore.put.record.id must be a string');
      }
      await store.put(record);
      if (record.expiresAt === undefined) {
        await store.mutate(record.id, stored => {
          deadlines.set(stored, Date.now() + NO_EXPIRY_TTL_MS);
          return false;
        });
      }
    },
    // An expired record reads as absent and cannot be consumed, as on Redis,
    // where its key is gone; the sweep removes it later. Expiry is judged on
    // the stored record (a copy carries no 60 s deadline), and `mutate` hands
    // over the record itself, so the reads copy it there.
    async getById(id) {
      /** @type {import('../index.js').MagicLinkRecord | null} */
      let found = null;
      await store.mutate(id, record => {
        if (!isExpired(record, Date.now())) {
          found = structuredClone(record);
        }
        return false;
      });
      return found;
    },
    async listByEmail(email) {
      const now = Date.now();
      /** @type {import('../index.js').MagicLinkRecord[]} */
      const live = [];
      await store.mutateByIndex(email, record => {
        if (!isExpired(record, now)) {
          live.push(structuredClone(record));
        }
        return false;
      });
      return live;
    },
    consume: id =>
      store.mutate(id, record => {
        const now = Date.now();
        return !isExpired(record, now) && markConsumed(record, now);
      }),

    async getAndConsume(id) {
      /** @type {import('../index.js').MagicLinkRecord | null} */
      let before = null;
      const consumed = await store.mutate(id, record => {
        const now = Date.now();
        if (isExpired(record, now)) {
          return false;
        }
        before = structuredClone(record);
        return markConsumed(record, now);
      });
      return before && { record: before, consumed };
    },

    async revokeByEmail(email) {
      const now = Date.now();
      return store.mutateByIndex(email, record => !isExpired(record, now) && markConsumed(record, now));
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
