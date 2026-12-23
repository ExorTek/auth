/**
 * Redis-backed store for magic links.
 *
 * Layout:
 *
 *   <keyPrefix><id>              — JSON blob of the record
 *   <keyPrefix>e:mlink:<email>   — SADD-set of the email's link ids
 *   <keyPrefix>rate:<email>      — per-email rate-limit counter (INCR + PEXPIRE)
 *
 * The record blob carries an EXPIRE tied to `record.expiresAt` so
 * finished links naturally roll off. `consume` runs a Lua CAS that
 * stamps `consumedAt` (keeping the TTL, Redis ≥ 6.0) — atomic across workers, no TOCTOU.
 *
 * Cluster-safe. Works with any client exposing `eval` + `get` + `set`
 * + `del` + `sadd` + `srem` + `smembers`. `ioredis` and `node-redis` take
 * their Lua arguments differently, so the script goes out through the
 * shared dialect-aware helper; both are covered by the integration suite.
 */

import { assertRedisClient } from '@exortek/shared/redis-guard';
import { isObject, isString } from '@exortek/shared/predicates';
import { createRedisIncrStore } from '@exortek/shared/incr-store';
import { evalScript } from '@exortek/shared/redis-helpers';
import { runStoreOp } from '@exortek/shared/store-error';
import { createRedisRecordStore } from '@exortek/shared/record-store';

import { MagicLinkError, ErrorCode } from '../errors.js';
import { invalidArgument } from '../internal/guards.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const storeError = (message, extra) => new MagicLinkError(ErrorCode.STORE_ERROR, message, extra);

// Atomic consume: only flips consumedAt if the record exists and
// hasn't been consumed yet. Returns 1 on success, 0 otherwise.
//
// cjson is used to read only: re-encoding the record would turn the caller's
// empty arrays into objects and round its numbers. The stamp is appended to the
// stored JSON instead; a later key wins in both JSON.parse and cjson, so it
// also overrides an explicit `consumedAt: null`.
const CONSUME_SCRIPT = `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local record = cjson.decode(raw)
-- cjson decodes a JSON null to a truthy sentinel, so a record carrying an
-- explicit consumedAt of null must not be mistaken for a consumed one.
if record.consumedAt ~= nil and record.consumedAt ~= cjson.null then
  return 0
end
redis.call('SET', KEYS[1], string.sub(raw, 1, -2) .. ',"consumedAt":' .. ARGV[1] .. '}', 'KEEPTTL')
return 1
`.trim();

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='mlink:']
 */

/**
 * @param {any} client
 * @param {RedisStoreOptions} [options]
 * @returns {import('../index.js').MagicLinkStore}
 */
export function redisStore(client, options = {}) {
  const wrap = (/** @type {string} */ msg) => invalidArgument(`redisStore.client: ${msg}`);
  assertRedisClient(client, ['eval', 'get', 'set', 'del'], wrap);

  const keyPrefix = options.keyPrefix ?? 'mlink:';
  const rk = (/** @type {string} */ id) => `${keyPrefix}${id}`;

  const recordStore = createRedisRecordStore(client, {
    kind: 'mlink',
    idField: 'id',
    indexField: 'email',
    keyPrefix,
    indexPrefix: 'e:',
    ttl: true,
    wrap,
    wrapRuntime: storeError,
  });

  const incrStore = createRedisIncrStore(client, { keyPrefix: `${keyPrefix}rate:`, wrapRuntime: storeError }, wrap);

  // Local functions, not `this.x`, so methods work when destructured.
  // `consume` runs its own script, outside the shared stores.
  async function consume(/** @type {string} */ id) {
    const raw = await runStoreOp('magic-link.consume: EVAL', storeError, () =>
      evalScript(client, CONSUME_SCRIPT, [rk(id)], [String(Date.now())]),
    );
    return Number(raw) === 1;
  }

  return {
    async put(record) {
      if (!isObject(record) || !isString(record.id)) {
        throw invalidArgument('redisStore.put.record.id must be a string');
      }
      const now = Date.now();
      const ttlMs = Math.max(1, (record.expiresAt ?? now + 60_000) - now);
      await recordStore.put(record, ttlMs);
    },

    async getById(id) {
      return /** @type {Promise<import('../index.js').MagicLinkRecord | null>} */ (recordStore.getById(id));
    },

    consume,

    async listByEmail(email) {
      return /** @type {Promise<import('../index.js').MagicLinkRecord[]>} */ (recordStore.listByIndex(email));
    },

    async revokeByEmail(email) {
      const pairs = await recordStore.fetchIndexRecords(email);
      let count = 0;
      for (const [id, record] of pairs) {
        if (!record) {
          continue;
        }
        const ok = await consume(id);
        if (ok) {
          count += 1;
        }
      }
      return count;
    },

    async incrRate(email, ttlMs) {
      return incrStore.incr(email, ttlMs);
    },
  };
}
