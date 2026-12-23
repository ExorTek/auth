/**
 * In-process memory store for API keys.
 *
 * Not cluster-safe — every worker has its own state. Use for dev,
 * single-node deployments, and tests. For multi-worker production use
 * {@link redisStore} or bring your own DB-backed implementation of
 * `ApiKeyStore`.
 *
 * Built on the shared record store: keyed by `id` (the primary lookup path)
 * with a `userId` reverse index for `listByUser` / `revokeAllForUser`.
 *
 * Capacity: the store holds at most `maxKeys` records. A full store first
 * reclaims expired keys; if every record is still live (revoked keys
 * included, since verify reports them), a new key is refused with
 * `STORE_FULL` instead of evicting someone's key.
 */

import { isNumber, isString } from '@exortek/shared/predicates';
import { createMemoryRecordStore } from '@exortek/shared/record-store';

import { assertKnownOptions, assertPositiveInt } from '../internal/guards.js';

/**
 * @typedef {object} MemoryStoreOptions
 * @property {number} [maxKeys=100000]  Cap on the records held; a new key beyond it is refused with `STORE_FULL`.
 */

/**
 * @param {MemoryStoreOptions} [options]
 * @returns {import('../index.js').ApiKeyStore & { _size: () => number }}
 */
export function memoryStore(options = {}) {
  assertKnownOptions(options, 'memoryStore.options', ['maxKeys']);
  const { maxKeys = 100_000 } = options;
  assertPositiveInt(maxKeys, 'memoryStore.options.maxKeys');
  const store = createMemoryRecordStore({
    idField: 'id',
    indexField: 'userId',
    copyStrategy: 'deep',
    capacity: {
      max: maxKeys,
      name: 'apikey memoryStore',
      isReclaimable: (record, now) => isNumber(record.expiresAt) && record.expiresAt <= now,
    },
  });

  function markRevoked(/** @type {any} */ record, /** @type {number} */ at, /** @type {string | undefined} */ reason) {
    if (record.revokedAt) {
      return false;
    }
    record.revokedAt = at;
    if (isString(reason)) {
      record.revokedReason = reason;
    }
    return true;
  }

  return {
    put: record => store.put(record),
    getById: id => /** @type {Promise<import('../index.js').ApiKeyRecord | null>} */ (store.getById(id)),
    update(id, patch) {
      // A revocation is final, as the Redis tombstone makes it: once a key is
      // revoked, a patch cannot clear or rewrite revokedAt / revokedReason.
      // Both calls run to completion synchronously, so no revoke slips between.
      let revoked = false;
      void store.mutate(id, record => {
        revoked = Boolean(record.revokedAt);
        return false;
      });
      const { revokedAt: _revokedAt, revokedReason: _revokedReason, ...rest } = patch;
      return /** @type {Promise<import('../index.js').ApiKeyRecord | null>} */ (
        store.update(id, revoked ? rest : patch)
      );
    },
    listByUser: userId => /** @type {Promise<import('../index.js').ApiKeyRecord[]>} */ (store.listByIndex(userId)),
    async touch(id, at) {
      await store.mutate(id, record => {
        if (!(typeof record.lastUsedAt === 'number' && record.lastUsedAt >= at)) {
          record.lastUsedAt = at;
          return true;
        }
        return false;
      });
    },
    revoke: (id, reason) => store.mutate(id, record => markRevoked(record, Date.now(), reason)),

    async revokeAllForUser(userId, reason) {
      const at = Date.now();
      return store.mutateByIndex(userId, record => markRevoked(record, at, reason));
    },

    _size: () => store._size(),
  };
}
