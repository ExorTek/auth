/**
 * Redis-backed store for API keys.
 *
 * Layout:
 *
 *   <keyPrefix><id>            — JSON blob of the record (primary lookup)
 *   <keyPrefix>rev:<id>        — revocation tombstone (see below)
 *   <keyPrefix>u:apikey:<userId> — SADD-set of the user's key ids
 *
 * Cluster-safe: state lives in Redis, so a key put on one worker is
 * immediately visible to every other. Takes an `ioredis` or
 * `node-redis@4+` client; any other client is refused.
 *
 * There is no TTL on the record — API keys are meant to be long-lived
 * and their `expiresAt` field is authoritative.
 *
 * **Why tombstones:** `update()` is a read-modify-write (GET → SET), so
 * a concurrent `revoke()` on another worker could be overwritten by an
 * in-flight update carrying the pre-revoke copy — silently un-revoking
 * the key. Revocations are therefore written to a separate
 * `<keyPrefix>rev:<id>` key that no update path ever touches; `getById()`
 * and `listByUser()` overlay it onto the record. A revocation can never
 * be lost to a lost-update race.
 */

import { isNumber, isString } from '@exortek/shared/predicates';
import { createRedisRecordStore } from '@exortek/shared/record-store';

import { ApiKeyError, ErrorCode } from '../errors.js';
import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const storeError = (message, extra) => new ApiKeyError(ErrorCode.STORE_ERROR, message, extra);

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='apikey:']
 */

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {RedisStoreOptions} [options]
 * @returns {import('../index.js').ApiKeyStore}
 */
export function redisStore(client, options = {}) {
  assertKnownOptions(options, 'redisStore.options', ['keyPrefix']);
  const keyPrefix = options.keyPrefix ?? 'apikey:';

  const store = createRedisRecordStore(client, {
    kind: 'apikey',
    idField: 'id',
    indexField: 'userId',
    keyPrefix,
    tombstones: true,
    tombstonePrefix: 'rev:',
    indexPrefix: 'u:',
    // `lastUsedAt` lives in `<keyPrefix>lu:<id>`: bumping it on every verify
    // must never rewrite the record from a stale read.
    touch: { field: 'lastUsedAt', prefix: 'lu:' },
    applyTombstone(record, tomb) {
      // The tombstone carries the revocation time; Date.now() only covers
      // tombstones written before `at` was recorded.
      record.revokedAt = record.revokedAt ?? (isNumber(tomb.at) ? tomb.at : Date.now());
      if (isString(tomb.reason) && record.revokedReason === undefined) {
        record.revokedReason = tomb.reason;
      }
      return record;
    },
    wrap: invalidArgument,
    wrapRuntime: storeError,
  });

  // Claim the tombstone with `SET NX` first: of any number of concurrent
  // revocations, across processes, only the one that creates it reports
  // `true`. The record is then patched through the compare-and-set update,
  // so the write cannot undo a concurrent change to the record.
  async function revokeOne(
    /** @type {string} */ id,
    /** @type {number} */ at,
    /** @type {string | undefined} */ reason,
  ) {
    if (!(await store.claimTombstone(id, { reason: reason ?? null, at }))) {
      return false;
    }
    /** @type {Record<string, unknown>} */
    const patch = { revokedAt: at };
    if (isString(reason)) {
      patch.revokedReason = reason;
    }
    await store.update(id, patch);
    return true;
  }

  return {
    put: record => store.put(record),
    getById: id => /** @type {Promise<import('../index.js').ApiKeyRecord | null>} */ (store.getById(id)),
    update: (id, patch) => /** @type {Promise<import('../index.js').ApiKeyRecord | null>} */ (store.update(id, patch)),
    listByUser: userId => /** @type {Promise<import('../index.js').ApiKeyRecord[]>} */ (store.listByIndex(userId)),
    touch: (id, at) => store.touch(id, at),

    async revoke(id, reason) {
      // A record that does not exist gets no tombstone.
      const existing = await store.readRecord(id);
      if (!existing || existing.revokedAt) {
        return false;
      }
      return revokeOne(id, Date.now(), reason);
    },

    async revokeAllForUser(userId, reason) {
      const pairs = await store.fetchIndexRecords(userId);
      const at = Date.now();
      const targets = pairs.filter(([, record]) => record && !record.revokedAt).map(([id]) => id);
      const won = await Promise.all(targets.map(id => revokeOne(id, at, reason)));
      return won.filter(Boolean).length;
    },
  };
}
