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
 * Round trips: `put` is one script (record, index entry and index expiry),
 * `getAndConsume` one script (a consuming verify), `revokeByEmail` two
 * `SMEMBERS` sent together and one script for every link of the email.
 *
 * Safe across workers. On a Redis Cluster client (ioredis `Cluster`,
 * node-redis `createCluster`) the record and its email index live in
 * different hash slots, which a cluster refuses to touch in one command
 * (`CROSSSLOT`). There `put` writes the record and the index with separate
 * commands, `listByEmail` reads the records key by key, and `revokeByEmail`
 * runs one single-key script per link. Every consume, the step that makes
 * a link single-use, is a script over the record key alone either way.
 *
 * Takes an `ioredis` or `node-redis` client. They take their Lua arguments
 * differently, so the script goes out through the shared dialect-aware
 * helper; both are covered by the integration suite.
 */

import { assertRedisClient } from '@exortek/shared/redis-guard';
import { isObject, isString } from '@exortek/shared/predicates';
import { createRedisIncrStore } from '@exortek/shared/incr-store';
import { evalScript, toPx } from '@exortek/shared/redis-helpers';
import { runStoreOp } from '@exortek/shared/store-error';
import { createRedisRecordStore } from '@exortek/shared/record-store';

import { MagicLinkError, ErrorCode } from '../errors.js';
import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const storeError = (message, extra) => new MagicLinkError(ErrorCode.STORE_ERROR, message, extra);

// Index sets: `<keyPrefix>e:mlink:<email>`, plus the set of an earlier version
// (`<keyPrefix>e:<email>`) that is still read and pruned, never written.
const KIND = 'mlink';
const INDEX_PREFIX = 'e:';

// The stamp is appended to the stored JSON rather than re-encoding the record:
// cjson would turn the caller's empty arrays into objects and round its
// numbers. A later key wins in both JSON.parse and cjson, so the stamp also
// overrides an explicit `consumedAt: null`. cjson decodes a JSON null to a
// truthy sentinel, so a record carrying an explicit consumedAt of null must
// not be mistaken for a consumed one.
const IS_CONSUMED = `
local function isConsumed(record)
  return record.consumedAt ~= nil and record.consumedAt ~= cjson.null
end
local function stamp(key, raw, at)
  redis.call('SET', key, string.sub(raw, 1, -2) .. ',"consumedAt":' .. at .. '}', 'KEEPTTL')
end
`;

// Atomic consume: only flips consumedAt if the record exists and hasn't been
// consumed yet. Returns 1 on success, 0 otherwise.
const CONSUME_SCRIPT = `${IS_CONSUMED}
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
if isConsumed(cjson.decode(raw)) then
  return 0
end
stamp(KEYS[1], raw, ARGV[1])
return 1
`.trim();

// Consume and read in one step: returns the record as it was before the call
// (nil when there is none). The caller tells from its consumedAt whether this
// call was the one that consumed it.
const GET_AND_CONSUME_SCRIPT = `${IS_CONSUMED}
local raw = redis.call('GET', KEYS[1])
if not raw then
  return false
end
if not isConsumed(cjson.decode(raw)) then
  stamp(KEYS[1], raw, ARGV[1])
end
return raw
`.trim();

// Write a record and index it in one step. KEYS: record[, index set]. ARGV:
// JSON, TTL in ms, id. The index set lives at least as long as the record and
// is never shortened, so it neither outlives every link nor orphans one.
const PUT_SCRIPT = `
redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
if KEYS[2] then
  redis.call('SADD', KEYS[2], ARGV[3])
  if redis.call('PTTL', KEYS[2]) < tonumber(ARGV[2]) then
    redis.call('PEXPIRE', KEYS[2], ARGV[2])
  end
end
return 1
`.trim();

// Revoke every listed link of one email in one step. KEYS: index set, earlier
// index set, then one record key per id. ARGV: now, email, then the ids.
// A record that is gone or now belongs to another email is pruned from both
// sets; one that is not this store's (another id under the key) is skipped.
// Returns how many links this call consumed.
const REVOKE_SCRIPT = `${IS_CONSUMED}
local count = 0
for i = 3, #KEYS do
  local id = ARGV[i]
  local raw = redis.call('GET', KEYS[i])
  local record = raw and cjson.decode(raw)
  if type(record) ~= 'table' or (record.id == id and record.email ~= ARGV[2]) then
    redis.call('SREM', KEYS[1], id)
    redis.call('SREM', KEYS[2], id)
  elseif record.id == id and not isConsumed(record) then
    stamp(KEYS[i], raw, ARGV[1])
    count = count + 1
  end
end
return count
`.trim();

// `REVOKE_SCRIPT` for one link, for a cluster, where the record keys of one
// email live in different slots. KEYS: record. ARGV: now, email, id. Returns
// 1 when this call consumed the link, 0 when it was left alone, -1 when its
// index entries should be pruned.
const REVOKE_ONE_SCRIPT = `${IS_CONSUMED}
local raw = redis.call('GET', KEYS[1])
local record = raw and cjson.decode(raw)
if type(record) ~= 'table' or (record.id == ARGV[3] and record.email ~= ARGV[2]) then
  return -1
end
if record.id == ARGV[3] and not isConsumed(record) then
  stamp(KEYS[1], raw, ARGV[1])
  return 1
end
return 0
`.trim();

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='mlink:']
 */

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {RedisStoreOptions} [options]
 * @returns {import('../index.js').MagicLinkStore}
 */
export function redisStore(client, options = {}) {
  assertKnownOptions(options, 'redisStore.options', ['keyPrefix']);
  const wrap = (/** @type {string} */ msg) => invalidArgument(`redisStore.client: ${msg}`);
  assertRedisClient(client, ['eval', 'get', 'set', 'del'], wrap);

  const keyPrefix = options.keyPrefix ?? 'mlink:';
  const rk = (/** @type {string} */ id) => `${keyPrefix}${id}`;
  const ik = (/** @type {string} */ email) => `${keyPrefix}${INDEX_PREFIX}${KIND}:${email}`;
  const legacyIk = (/** @type {string} */ email) => `${keyPrefix}${INDEX_PREFIX}${email}`;

  const recordStore = createRedisRecordStore(client, {
    kind: KIND,
    idField: 'id',
    indexField: 'email',
    keyPrefix,
    indexPrefix: INDEX_PREFIX,
    ttl: true,
    wrap,
    wrapRuntime: storeError,
  });
  const { smembers, srem, cluster } = recordStore.helpers;

  const incrStore = createRedisIncrStore(client, { keyPrefix: `${keyPrefix}rate:`, wrapRuntime: storeError }, wrap);

  /**
   * @param {string} name
   * @param {string} script
   * @param {string[]} keys
   * @param {string[]} args
   */
  const run = (name, script, keys, args) =>
    runStoreOp(`magic-link.${name}: EVAL`, storeError, () => evalScript(client, script, keys, args));

  // Local functions, not `this.x`, so methods work when destructured.
  async function consume(/** @type {string} */ id) {
    return Number(await run('consume', CONSUME_SCRIPT, [rk(id)], [String(Date.now())])) === 1;
  }

  return {
    async put(record) {
      if (!isObject(record) || !isString(record.id)) {
        throw invalidArgument('redisStore.put.record.id must be a string');
      }
      const now = Date.now();
      const ttlMs = toPx((record.expiresAt ?? now + 60_000) - now);
      if (cluster) {
        // The record, the index entry and its expiry as separate commands.
        await recordStore.put(record, ttlMs);
        return;
      }
      const keys = isString(record.email) ? [rk(record.id), ik(record.email)] : [rk(record.id)];
      await run('put', PUT_SCRIPT, keys, [JSON.stringify(record), String(ttlMs), record.id]);
    },

    async getById(id) {
      return /** @type {Promise<import('../index.js').MagicLinkRecord | null>} */ (recordStore.getById(id));
    },

    consume,

    async getAndConsume(id) {
      const raw = await run('getAndConsume', GET_AND_CONSUME_SCRIPT, [rk(id)], [String(Date.now())]);
      const record = recordStore.helpers.parseRecord(raw ?? null);
      if (!record) {
        return null;
      }
      return { record: /** @type {import('../index.js').MagicLinkRecord} */ (record), consumed: !record.consumedAt };
    },

    async listByEmail(email) {
      return /** @type {Promise<import('../index.js').MagicLinkRecord[]>} */ (recordStore.listByIndex(email));
    },

    async revokeByEmail(email) {
      const [current, legacy] = await Promise.all([smembers(ik(email)), smembers(legacyIk(email))]);
      const ids = [...new Set([...(current ?? []), ...(legacy ?? [])])];
      if (ids.length === 0) {
        return 0;
      }
      if (cluster) {
        const now = String(Date.now());
        const outcomes = await Promise.all(
          ids.map(id => run('revokeByEmail', REVOKE_ONE_SCRIPT, [rk(id)], [now, email, id])),
        );
        let count = 0;
        for (let i = 0; i < ids.length; i++) {
          const outcome = Number(outcomes[i]);
          if (outcome === 1) {
            count++;
          } else if (outcome === -1) {
            await Promise.all([srem(ik(email), ids[i]), srem(legacyIk(email), ids[i])]);
          }
        }
        return count;
      }
      const keys = [ik(email), legacyIk(email), ...ids.map(rk)];
      return Number(await run('revokeByEmail', REVOKE_SCRIPT, keys, [String(Date.now()), email, ...ids]));
    },

    async incrRate(email, ttlMs) {
      return incrStore.incr(email, ttlMs);
    },
  };
}
