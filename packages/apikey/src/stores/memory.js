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
 */

import { isString } from '@exortek/shared/predicates';
import { createMemoryRecordStore } from '@exortek/shared/record-store';

/**
 * @returns {import('../index.js').ApiKeyStore & { _size: () => number }}
 */
export function memoryStore() {
  const store = createMemoryRecordStore({
    idField: 'id',
    indexField: 'userId',
    copyStrategy: 'deep',
  });

  function markRevoked(record, at, reason) {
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
    getById: id => store.getById(id),
    update: (id, patch) => store.update(id, patch),
    listByUser: userId => store.listByIndex(userId),
    revoke: (id, reason) => store.mutate(id, record => markRevoked(record, Date.now(), reason)),

    async revokeAllForUser(userId, reason) {
      const at = Date.now();
      return store.mutateByIndex(userId, record => markRevoked(record, at, reason));
    },

    _size: () => store._size(),
  };
}
