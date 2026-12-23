/**
 * Shared token-registry store — the blacklist / refresh-token registry that
 * `@exortek/jwt` and `@exortek/paseto` both ship. Memory and Redis factories.
 *
 * Interface (the `Store` shape):
 *   add(key, expiresAt, metadata?) → void
 *   has(key)                       → boolean
 *   get(key)                       → StoreRecord | null
 *   delete(key)                    → void
 *   deleteAll(filter)              → number   (metadata-match delete; a
 *                                    `familyId` filter uses a family index)
 *   markUsed(key, nowSec)          → { swapped, record } | null   (atomic CAS)
 *   rotate(key, nowSec, child, guard) → RotateResult | null  (atomic: stamp
 *                                    the parent used and store its successor
 *                                    in one step, unless the family is revoked)
 *   size()                         → number   (memory only; Redis throws)
 *   _stop()                        → void
 *
 * The two consumers differed only in their error class and their default
 * Redis key prefix — everything else was copy-pasted, and that duplication
 * had already produced shipped Redis-dialect bugs. Both now bind this one
 * implementation.
 *
 * @typedef {Object} StoreRecord
 * @property {number} expiresAt
 * @property {Record<string, unknown>} [metadata]
 *
 * @typedef {Object} MarkUsedResult
 * @property {boolean} swapped   true if this call stamped usedAt (was null before)
 * @property {StoreRecord} record
 *
 * @typedef {Object} RotateChild
 * @property {string} key                        store key of the successor record
 * @property {number} expiresAt                  NumericDate
 * @property {Record<string, unknown>} metadata
 *
 * @typedef {Object} RotateGuard
 * @property {string} [revokedKey]   key of the family's revocation record; when present it blocks the rotation
 * @property {number} [startedAt]    ms epoch the lineage started; a revocation recorded before it does not block
 * @property {string} [successor]    base64url value kept on the parent for grace-window replays
 *
 * @typedef {Object} RotateResult
 * @property {'rotated' | 'used' | 'revoked'} outcome
 *   `rotated`: the parent is stamped used and the successor is stored.
 *   `used`: the parent was already used; nothing changed.
 *   `revoked`: the family is revoked; nothing changed.
 * @property {StoreRecord} record   the parent record after the operation
 *
 * @typedef {Object} Store
 * @property {(key: string, expiresAt: number, metadata?: Record<string, unknown>) => Promise<void>} add
 * @property {(key: string) => Promise<boolean>} has
 * @property {(key: string) => Promise<StoreRecord | null>} get
 * @property {(key: string) => Promise<void>} delete
 * @property {(filter: Record<string, unknown>) => Promise<number>} deleteAll
 * @property {(key: string, nowSec: number) => Promise<MarkUsedResult | null>} [markUsed]
 * @property {(key: string, nowSec: number, child: RotateChild, guard?: RotateGuard) => Promise<RotateResult | null>} [rotate]
 * @property {() => number} size
 * @property {number} [maxSize]   memory store only
 * @property {() => void} _stop
 */

import { createBoundedMap, isStoreFull } from './bounded-map.js';
import { isObject, isNonEmptyString, isFiniteNumber, isInteger, isFunction } from './predicates.js';
import { assertRedisClient } from './redis-guard.js';
import { createRedisHelpers, detectDialect, evalScript } from './redis-helpers.js';
import { createSweeper } from './sweeper.js';
import { attemptId } from './random.js';
import { errorMessage } from './errors.js';

const nowSeconds = () => Math.floor(Date.now() / 1000);

const DEFAULT_MEMORY_MAX_SIZE = 1_000_000;

const familyOf = (/** @type {{ metadata?: Record<string, unknown> | null }} */ record) => {
  const id = record.metadata?.familyId;
  return isNonEmptyString(id) ? id : undefined;
};

/**
 * Whether a family revocation record blocks a lineage that started at
 * `startedAt` (ms epoch). A record without a usable `revokedAt`, or a lineage
 * without a start time, is always blocked: an unreadable revocation must not
 * let a family back in. A lineage started after the revocation (a new login
 * reusing the family id) is not blocked.
 *
 * @param {{ metadata?: Record<string, unknown> } | null | undefined} revocation
 * @param {unknown} startedAt
 * @returns {boolean}
 */
export function revocationBlocks(revocation, startedAt) {
  if (!revocation) {
    return false;
  }
  const revokedAt = revocation.metadata?.revokedAt;
  return !(isFiniteNumber(revokedAt) && isFiniteNumber(startedAt) && startedAt > revokedAt);
}

// A sealed successor is base64url; anything else would break the stored JSON.
const SUCCESSOR_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Whether a record's metadata matches every `filter` entry: the one filter
 * rule of `deleteAll`, for both stores.
 *
 * @param {Record<string, unknown> | null | undefined} meta
 * @param {Record<string, unknown>} filter
 * @returns {boolean}
 */
function metadataMatches(meta, filter) {
  return !!meta && Object.entries(filter).every(([k, v]) => meta[k] === v);
}

/**
 * Refuse a `deleteAll` filter that would match more than the caller meant:
 * an empty filter matches every record with metadata, and an `undefined`
 * value (a filter built from an unset variable) matches every record that
 * lacks the key. Either one would delete revocations wholesale.
 *
 * @param {(msg: string) => Error} fail
 * @param {string} name
 * @param {unknown} filter
 * @returns {asserts filter is Record<string, unknown>}
 */
function assertFilter(fail, name, filter) {
  if (!isObject(filter)) {
    throw fail(`${name}.deleteAll: filter must be an object of metadata key/value pairs`);
  }
  const entries = Object.entries(filter);
  if (entries.length === 0) {
    throw fail(`${name}.deleteAll: filter must name at least one metadata key`);
  }
  const unset = entries.find(([, v]) => v === undefined);
  if (unset) {
    throw fail(`${name}.deleteAll: filter.${unset[0]} is undefined`);
  }
}

/**
 * A refresh record that was never rotated, as `token-pair.js` writes it.
 * Forgetting one only signs that session out. Everything else (blacklist
 * entries, family tombstones, used refresh records) keeps a token refused,
 * so dropping it early would accept that token again.
 *
 * @param {{ metadata?: Record<string, unknown> }} record
 * @returns {boolean}
 */
function isUnusedRefresh(record) {
  const meta = record.metadata;
  return !!meta && familyOf(record) !== undefined && 'payload' in meta && meta.usedAt === null;
}

/**
 * @param {new (code: any, message: string, extra?: object) => Error} StoreError
 * @param {any} code
 * @returns {{ fail: (msg: string, cause?: unknown) => Error, isOwn: (err: unknown) => boolean }}
 */
function errorKit(StoreError, code) {
  return {
    fail: (msg, cause) => new StoreError(code, msg, cause === undefined ? undefined : { cause }),
    isOwn: err => err instanceof StoreError,
  };
}

/**
 * @param {(msg: string) => Error} fail
 * @param {string} name
 * @param {RotateChild} child
 * @param {RotateGuard} guard
 */
function assertRotateArgs(fail, name, child, guard) {
  if (!isObject(child) || !isNonEmptyString(child.key) || !isFiniteNumber(child.expiresAt)) {
    throw fail(`${name}.rotate: child must be { key, expiresAt, metadata }`);
  }
  if (!isObject(guard)) {
    throw fail(`${name}.rotate: guard must be an object`);
  }
  if (
    guard.successor !== undefined &&
    !(isNonEmptyString(guard.successor) && SUCCESSOR_PATTERN.test(guard.successor))
  ) {
    throw fail(`${name}.rotate: guard.successor must be a base64url string`);
  }
}

// MEMORY

/**
 * @param {object} binding
 * @param {new (code: any, message: string, extra?: object) => Error} binding.StoreError
 * @param {any} binding.storeErrorCode
 * @param {(interval: string | number) => number} binding.parseIntervalSeconds
 *   Parse the GC interval to whole seconds (each package layers its own
 *   duration-unit conventions on top of `@exortek/shared/duration`).
 * @param {import('./registry-store.js').MemoryConfig} [options]
 * @returns {Store}
 *
 * @typedef {Object} MemoryConfig
 * @property {number} [maxSize]
 * @property {{ strategy?: 'interval' | 'lazy' | 'lru', interval?: string | number, maxSize?: number }} [gc]
 */
export function createMemoryRegistryStore({ StoreError, storeErrorCode, parseIntervalSeconds }, options) {
  const { fail } = errorKit(StoreError, storeErrorCode);

  const opts = options || {};
  const gc = opts.gc || {};
  const strategy = gc.strategy || 'interval';
  // An explicit `lru` strategy makes room by evicting the oldest refresh record
  // that was never rotated. Nothing else is ever evicted while it is live:
  // forgetting a blacklist entry would un-revoke its token. When no room can be
  // made, and under every other strategy, a full store rejects new records.
  const evicting = strategy === 'lru';
  const maxSize = gc.maxSize ?? opts.maxSize ?? DEFAULT_MEMORY_MAX_SIZE;
  const intervalMs =
    strategy === 'interval' || strategy === 'lru'
      ? Math.max(1000, parseIntervalSeconds(gc.interval ?? '5m') * 1000)
      : 0;
  if (maxSize !== Infinity && !(isInteger(maxSize) && maxSize >= 1)) {
    throw fail(`memory-store: maxSize must be a positive integer; got ${maxSize}`);
  }

  // familyId → keys of its records, so a family revoke is O(family size).
  /** @type {Map<string, Set<string>>} */
  const families = new Map();

  const unindex = (/** @type {string} */ key, /** @type {StoreRecord} */ record) => {
    const fam = record && familyOf(record);
    if (fam === undefined) {
      return;
    }
    const keys = families.get(fam);
    if (keys) {
      keys.delete(key);
      if (keys.size === 0) {
        families.delete(fam);
      }
    }
  };

  const records = createBoundedMap(
    /** @type {import('./bounded-map.js').BoundedMapOptions<StoreRecord>} */ ({
      maxKeys: maxSize === Infinity ? Number.MAX_SAFE_INTEGER : maxSize,
      name: 'memory-store',
      isExpired: (record, now) => record.expiresAt <= Math.floor(now / 1000),
      isProtected: (record, now) => record.expiresAt > Math.floor(now / 1000) && !(evicting && isUnusedRefresh(record)),
      onRemove: unindex,
    }),
  );

  const put = (/** @type {string} */ key, /** @type {StoreRecord} */ record) => {
    const prev = records.get(key);
    records.set(key, record);
    if (prev) {
      unindex(key, prev);
    }
    const fam = familyOf(record);
    if (fam !== undefined) {
      let keys = families.get(fam);
      if (!keys) {
        keys = new Set();
        families.set(fam, keys);
      }
      keys.add(key);
    }
  };

  // Records are copied in and out, so a caller that mutates the metadata it
  // passed in, or a record it got back, cannot change what is stored. A
  // Redis store gets the same isolation from JSON.
  const copy = (/** @type {StoreRecord} */ record) => structuredClone(record);
  const copyMetadata = (/** @type {Record<string, unknown>} */ metadata, /** @type {string} */ what) => {
    try {
      return structuredClone(metadata);
    } catch (err) {
      throw fail(`memory-store.${what}: metadata must be cloneable (${errorMessage(err)})`, err);
    }
  };

  const sweeper = createSweeper(records.sweep, intervalMs);
  if (intervalMs > 0) {
    sweeper.start();
  }

  return {
    async add(key, expiresAt, metadata) {
      if (!isNonEmptyString(key)) {
        throw fail('memory-store.add: key must be a non-empty string');
      }
      if (!isFiniteNumber(expiresAt)) {
        throw fail('memory-store.add: expiresAt must be a finite NumericDate');
      }
      const record = { expiresAt, ...(metadata ? { metadata: copyMetadata(metadata, 'add') } : {}) };
      try {
        put(key, record);
      } catch (err) {
        if (isStoreFull(err)) {
          throw fail(`memory-store.add: store is full (maxSize ${maxSize}); raise maxSize or use a Redis store`, err);
        }
        throw err;
      }
    },
    async has(key) {
      return records.get(key) !== undefined;
    },
    async get(key) {
      const record = records.get(key);
      return record ? copy(record) : null;
    },
    async delete(key) {
      records.delete(key);
    },
    async deleteAll(filter) {
      assertFilter(fail, 'memory-store', filter);
      let count = 0;
      const fam = filter.familyId;
      if (isNonEmptyString(fam)) {
        // Indexed path: only the family's own records are visited.
        for (const k of [...(families.get(fam) ?? [])]) {
          const record = records.get(k);
          if (record && metadataMatches(record.metadata, filter)) {
            records.delete(k);
            count++;
          }
        }
        return count;
      }
      for (const [k, record] of records) {
        if (metadataMatches(record.metadata, filter)) {
          records.delete(k);
          count++;
        }
      }
      return count;
    },
    async markUsed(key, markNowSec) {
      const record = records.get(key);
      if (!record) {
        return null;
      }
      const meta = record.metadata || {};
      if (meta.usedAt != null) {
        return { swapped: false, record: copy(record) };
      }
      const updated = { ...record, metadata: { ...meta, usedAt: markNowSec } };
      put(key, updated);
      return { swapped: true, record: copy(updated) };
    },
    async rotate(key, markNowSec, child, guard = {}) {
      assertRotateArgs(fail, 'memory-store', child, guard);
      const record = records.get(key);
      if (!record) {
        return null;
      }
      const meta = record.metadata || {};
      if (meta.usedAt != null) {
        return { outcome: 'used', record: copy(record) };
      }
      if (guard.revokedKey && revocationBlocks(records.get(guard.revokedKey), guard.startedAt)) {
        return { outcome: 'revoked', record: copy(record) };
      }
      const successor = { expiresAt: child.expiresAt, metadata: copyMetadata(child.metadata, 'rotate') };
      // Successor first: a full store refuses it before the parent is spent.
      try {
        put(child.key, successor);
      } catch (err) {
        if (isStoreFull(err)) {
          throw fail(
            `memory-store.rotate: store is full (maxSize ${maxSize}); raise maxSize or use a Redis store`,
            err,
          );
        }
        throw err;
      }
      const stamped = { ...meta, usedAt: markNowSec, ...(guard.successor ? { successor: guard.successor } : {}) };
      const updated = { ...record, metadata: stamped };
      put(key, updated);
      return { outcome: 'rotated', record: copy(updated) };
    },
    size() {
      return records.size;
    },
    maxSize,
    _stop: sweeper.stop,
  };
}

// REDIS

// Atomically stamp `usedAt` if the record has not been used yet.
// ARGV: usedAt, attempt id. Returns [swapped(0|1), raw] or nil when the key
// doesn't exist.
//
// The stamp is spliced onto the front of the stored JSON as a top-level
// `usedAt` field instead of decoding and re-encoding the record with cjson:
// cjson turns empty arrays into `{}`, prints numbers with 14 significant
// digits, and decodes `metadata: null` to a userdata value the script
// cannot index — every rotation would have silently rewritten the token
// payload kept in the metadata. `add` always writes `{"expiresAt":…`, so a
// record that starts with `{"usedAt":` has been stamped. KEEPTTL keeps the
// record's expiry.
//
// The stamp carries the caller's attempt id (`usedBy`). A client that loses
// the reply to a dropped connection resends the command (ioredis does by
// default), and Redis runs the script a second time; finding its own attempt
// id, the second run reports the swap the first one made instead of a reuse.
const MARK_USED_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then return nil end
if string.sub(raw, 1, 10) == '{"usedAt":' then
  if string.match(raw, '^{"usedAt":[^,]*,"usedBy":"([^"]*)"') == ARGV[2] then
    return {1, raw}
  end
  return {0, raw}
end
local stamped = '{"usedAt":' .. ARGV[1] .. ',"usedBy":"' .. ARGV[2] .. '",' .. string.sub(raw, 2)
redis.call('SET', KEYS[1], stamped, 'KEEPTTL')
return {1, stamped}
`;

// A record write that also indexes it in its family, in one round trip.
// KEYS: record, family index set. ARGV: record JSON, TTL in ms.
// The index never expires before the record it points at.
const ADD_LUA = `
local ttl = tonumber(ARGV[2])
redis.call('SADD', KEYS[2], KEYS[1])
if redis.call('PTTL', KEYS[2]) < ttl then
  redis.call('PEXPIRE', KEYS[2], ttl)
end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl)
return 1
`;

// One refresh rotation as a single atomic step. Nothing changes unless the
// parent exists, is unused and its family is not revoked; then the parent is
// stamped used (with its sealed successor, for grace-window replays) and the
// successor is stored and added to the family index.
//
// KEYS: parent, successor, family index set, family revocation record.
// ARGV: usedAt, successor JSON, successor TTL in ms, lineage start (ms, or ''),
//       sealed successor (or ''), '1' to index the successor, '1' to check the
//       revocation record, attempt id.
// Returns nil (no parent), {1, raw} (already used), {2, raw} (revoked) or
// {3, stamped}. A parent already stamped with this call's attempt id is the
// same rotation resent after a lost reply: it returns {3, raw} again.
//
// The parent is stamped the way MARK_USED_LUA does it, by splicing onto the
// front of the stored JSON, so its metadata is never re-encoded. The decode
// below only reads: a parent stamped inside its metadata by an earlier version
// is already used.
const ROTATE_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then return nil end
if string.sub(raw, 1, 10) == '{"usedAt":' then
  if string.match(raw, '^{"usedAt":[^,]*,"usedBy":"([^"]*)"') == ARGV[8] then
    return {3, raw}
  end
  return {1, raw}
end
local okParent, parent = pcall(cjson.decode, raw)
if okParent and type(parent) == 'table' and type(parent.metadata) == 'table'
  and type(parent.metadata.usedAt) == 'number' then
  return {1, raw}
end
if ARGV[7] == '1' then
  local rev = redis.call('GET', KEYS[4])
  if rev then
    local revokedAt = nil
    local ok, decoded = pcall(cjson.decode, rev)
    if ok and type(decoded) == 'table' and type(decoded.metadata) == 'table' then
      revokedAt = tonumber(decoded.metadata.revokedAt)
    end
    local startedAt = tonumber(ARGV[4])
    if not (revokedAt and startedAt and startedAt > revokedAt) then
      return {2, raw}
    end
  end
end
local ttl = tonumber(ARGV[3])
if ARGV[6] == '1' then
  redis.call('SADD', KEYS[3], KEYS[2])
  if redis.call('PTTL', KEYS[3]) < ttl then
    redis.call('PEXPIRE', KEYS[3], ttl)
  end
end
redis.call('SET', KEYS[2], ARGV[2], 'PX', ttl)
local head = '{"usedAt":' .. ARGV[1] .. ',"usedBy":"' .. ARGV[8] .. '"'
if ARGV[5] ~= '' then
  head = head .. ',"successor":"' .. ARGV[5] .. '"'
end
local stamped = head .. ',' .. string.sub(raw, 2)
redis.call('SET', KEYS[1], stamped, 'KEEPTTL')
return {3, stamped}
`;

const ROTATE_OUTCOMES = /** @type {const} */ ({ 1: 'used', 2: 'revoked', 3: 'rotated' });

/**
 * Decode a stored Redis record. A `usedAt` stamped by {@link MARK_USED_LUA}
 * sits at the top level and is folded into `metadata`, the shape the memory
 * store returns. A `metadata.usedAt` written by an earlier version (which
 * stamped inside the metadata) wins, so a token used before an upgrade stays
 * used.
 *
 * @param {any} parsed  the JSON-parsed stored value
 * @returns {StoreRecord}
 */
function decodeRecord(parsed) {
  /** @type {Record<string, unknown> | null} */
  let metadata = isObject(parsed.metadata) ? parsed.metadata : null;
  if (parsed.usedAt != null && (metadata === null || metadata.usedAt == null)) {
    metadata = { ...metadata, usedAt: parsed.usedAt };
  }
  if (typeof parsed.successor === 'string' && metadata !== null && metadata.successor == null) {
    metadata = { ...metadata, successor: parsed.successor };
  }
  return { expiresAt: parsed.expiresAt, ...(metadata ? { metadata } : {}) };
}

/**
 * Does a raw stored value's metadata match every `filter` entry? Values that
 * are gone or not records never match.
 *
 * @param {string | null} raw
 * @param {Record<string, unknown>} filter
 * @returns {boolean}
 */
function matchesFilter(raw, filter) {
  if (raw == null) {
    return false;
  }
  let meta;
  try {
    meta = decodeRecord(JSON.parse(raw)).metadata;
  } catch {
    return false;
  }
  return metadataMatches(meta, filter);
}

/**
 * @param {object} binding
 * @param {new (code: any, message: string, extra?: object) => Error} binding.StoreError
 * @param {any} binding.storeErrorCode
 * @param {string} binding.defaultKeyPrefix
 * @param {object} options
 * @param {any} options.client               ioredis or redis@4 client
 * @param {string} [options.keyPrefix]
 * @param {'ioredis' | 'node-redis'} [options.dialect]
 *   Override auto-detection for wrapped/proxied clients.
 * @param {boolean} [options.scanLegacyFamilies=false]
 *   Let `deleteAll({ familyId })` scan the whole key prefix when the family
 *   has no index. Only records written before the family index existed need
 *   it; every scan reads every key under the prefix.
 * @returns {Store}
 */
export function createRedisRegistryStore({ StoreError, storeErrorCode, defaultKeyPrefix }, options) {
  const { fail, isOwn } = errorKit(StoreError, storeErrorCode);

  if (!isObject(options)) {
    throw fail('redis-store: options.client is required (an ioredis or redis@4 instance)');
  }
  const client = options.client;
  assertRedisClient(client, ['get', 'set', 'del', 'exists', 'scan', 'eval'], msg => fail(`redis-store: ${msg}`));
  const keyPrefix = options.keyPrefix || defaultKeyPrefix;
  const dialect = options.dialect ?? detectDialect(client);
  const scanLegacyFamilies = options.scanLegacyFamilies ?? false;
  if (typeof scanLegacyFamilies !== 'boolean') {
    throw fail('redis-store: options.scanLegacyFamilies must be a boolean');
  }

  const build = (/** @type {string} */ key) => `${keyPrefix}${key}`;
  const helpers = createRedisHelpers(client, dialect, msg => fail(`redis-store: ${msg}`));
  // A record key and its family index hash to different cluster slots, so a
  // cluster client cannot write both from one script.
  const cluster = isFunction(client.nodes);
  // One SREM for many members (helpers.srem takes one).
  const sremMany = (/** @type {string} */ key, /** @type {string[]} */ members) =>
    isFunction(client.srem) ? client.srem(key, ...members) : client.sRem(key, members);
  // Set of the full record keys of one family. The `~fam~` marker keeps it
  // apart from record keys, which are opaque token ids / hashes.
  const familyKey = (/** @type {string} */ id) => `${keyPrefix}~fam~${id}`;

  // The pre-index path: walk every key under the prefix. Still used for
  // filters without a `familyId`, and with `scanLegacyFamilies` for families
  // written before the index.
  const scanDelete = async (/** @type {Record<string, unknown>} */ filter) => {
    // Glob-escape the prefix: a `*`, `?` or `[` in it would otherwise
    // widen the match to keys outside this store.
    const pattern = `${keyPrefix.replace(/[*?[\]\\]/g, '\\$&')}*`;
    // Redis cursors are protocol strings. node-redis typed them as numbers
    // through v5 but requires a string from v6 on, and the declared peer
    // range admits v6 — so seed a string for both dialects.
    let cursor = '0';
    let count = 0;
    do {
      const result =
        dialect === 'ioredis'
          ? await client.scan(cursor, 'MATCH', pattern, 'COUNT', 100)
          : await client.scan(cursor, { MATCH: pattern, COUNT: 100 });
      const [nextCursor, keys] = dialect === 'ioredis' ? result : [result.cursor, result.keys];
      cursor = nextCursor;
      // One MGET and one DEL per SCAN page instead of a round trip per key.
      const values = await helpers.mget(keys);
      const doomed = keys.filter((/** @type {string} */ _fullKey, /** @type {number} */ i) =>
        matchesFilter(values[i], filter),
      );
      if (doomed.length > 0) {
        count += Number(await client.del(doomed));
      }
    } while (String(cursor) !== '0');
    return count;
  };

  // Indexed delete for a `familyId` filter. Returns null when the family has
  // no index: already revoked, expired, unknown, or written before the index.
  const indexedDelete = async (/** @type {string} */ id, /** @type {Record<string, unknown>} */ filter) => {
    const fKey = familyKey(id);
    const members = await helpers.smembers(fKey);
    if (!members || members.length === 0) {
      return null;
    }
    const onlyFamily = Object.keys(filter).length === 1;
    let count = 0;
    for (let i = 0; i < members.length; i += 500) {
      const chunk = members.slice(i, i + 500);
      const values = await helpers.mget(chunk);
      // The index can hold stale members (expired, deleted, or re-added under
      // another family); the stored value stays the source of truth.
      const doomed = chunk.filter((_k, j) => matchesFilter(values[j], filter));
      if (doomed.length > 0) {
        count += Number(await client.del(doomed));
      }
      if (!onlyFamily) {
        const gone = chunk.filter((_k, j) => values[j] == null || doomed.includes(chunk[j]));
        if (gone.length > 0) {
          await sremMany(fKey, gone);
        }
      }
    }
    if (onlyFamily) {
      await client.del(fKey);
    }
    return count;
  };

  return {
    async add(key, expiresAt, metadata) {
      if (!isNonEmptyString(key)) {
        throw fail('redis-store.add: key must be a non-empty string');
      }
      if (!isFiniteNumber(expiresAt)) {
        throw fail('redis-store.add: expiresAt must be a finite NumericDate');
      }
      const ttl = Math.max(1, Math.floor(expiresAt - nowSeconds()));
      const payload = JSON.stringify({ expiresAt, metadata: metadata || null });
      const fullKey = build(key);
      try {
        const fam = familyOf({ metadata });
        if (fam !== undefined && !cluster) {
          await evalScript(client, ADD_LUA, [fullKey, familyKey(fam)], [payload, String(ttl * 1000)], dialect);
          return;
        }
        if (fam !== undefined) {
          // Index first: a crash between the two writes leaves a harmless
          // stale member, never an unindexed live record.
          await helpers.sadd(familyKey(fam), fullKey);
          await helpers.expireAtLeast(familyKey(fam), ttl * 1000);
        }
        await helpers.setWithTTL(fullKey, payload, ttl * 1000);
      } catch (err) {
        throw fail(`redis-store.add: SET failed — ${errorMessage(err)}`, err);
      }
    },
    async has(key) {
      try {
        const n = await client.exists(build(key));
        return Number(n) > 0;
      } catch (err) {
        throw fail(`redis-store.has: EXISTS failed — ${errorMessage(err)}`, err);
      }
    },
    async get(key) {
      try {
        const raw = await client.get(build(key));
        if (raw == null) {
          return null;
        }
        return decodeRecord(JSON.parse(raw));
      } catch (err) {
        if (isOwn(err)) {
          throw err;
        }
        throw fail(`redis-store.get: failed — ${errorMessage(err)}`, err);
      }
    },
    async delete(key) {
      try {
        await client.del(build(key));
      } catch (err) {
        throw fail(`redis-store.delete: DEL failed — ${errorMessage(err)}`, err);
      }
    },
    async deleteAll(filter) {
      assertFilter(fail, 'redis-store', filter);
      try {
        const fam = filter.familyId;
        if (isNonEmptyString(fam)) {
          const indexed = await indexedDelete(fam, filter);
          // An empty index is the ordinary case (a family revoked twice, an
          // expired or unknown id); scanning for it would cost one round trip
          // per hundred keys of the whole prefix on every such call.
          if (indexed !== null || !scanLegacyFamilies) {
            return indexed ?? 0;
          }
        }
        return await scanDelete(filter);
      } catch (err) {
        if (isOwn(err)) {
          throw err;
        }
        throw fail(`redis-store.deleteAll: SCAN/DEL failed — ${errorMessage(err)}`, err);
      }
    },
    async markUsed(key, markNowSec) {
      try {
        const result = await evalScript(
          client,
          MARK_USED_LUA,
          [build(key)],
          [String(markNowSec), attemptId()],
          dialect,
        );
        if (result == null) {
          return null;
        }
        const [swapped, raw] = result;
        const parsed = JSON.parse(raw);
        // A record stamped by an earlier version carries its own
        // `metadata.usedAt` — already used, so this call did not swap.
        const legacyUsed = isObject(parsed.metadata) && parsed.metadata.usedAt != null;
        return { swapped: Number(swapped) === 1 && !legacyUsed, record: decodeRecord(parsed) };
      } catch (err) {
        if (isOwn(err)) {
          throw err;
        }
        throw fail(`redis-store.markUsed: EVAL failed — ${errorMessage(err)}`, err);
      }
    },
    async rotate(key, markNowSec, child, guard = {}) {
      assertRotateArgs(fail, 'redis-store', child, guard);
      const ttlMs = Math.max(1, Math.floor(child.expiresAt - nowSeconds())) * 1000;
      const fam = familyOf({ metadata: child.metadata });
      const childKey = build(child.key);
      const keys = [
        build(key),
        childKey,
        fam === undefined ? childKey : familyKey(fam),
        guard.revokedKey ? build(guard.revokedKey) : childKey,
      ];
      const args = [
        String(markNowSec),
        JSON.stringify({ expiresAt: child.expiresAt, metadata: child.metadata || null }),
        String(ttlMs),
        isFiniteNumber(guard.startedAt) ? String(guard.startedAt) : '',
        guard.successor ?? '',
        fam === undefined ? '0' : '1',
        guard.revokedKey ? '1' : '0',
        attemptId(),
      ];
      try {
        const result = await evalScript(client, ROTATE_LUA, keys, args, dialect);
        if (result == null) {
          return null;
        }
        const [code, raw] = result;
        const outcome = ROTATE_OUTCOMES[/** @type {1 | 2 | 3} */ (Number(code))];
        if (outcome === undefined) {
          throw fail(`redis-store.rotate: unexpected script result ${JSON.stringify(code)}`);
        }
        return { outcome, record: decodeRecord(JSON.parse(raw)) };
      } catch (err) {
        if (isOwn(err)) {
          throw err;
        }
        throw fail(`redis-store.rotate: EVAL failed — ${errorMessage(err)}`, err);
      }
    },
    size() {
      throw fail('redis-store.size: not supported — Redis has no cheap "count keys matching prefix" operation');
    },
    _stop() {
      /* nothing to clean up — TTL is native */
    },
  };
}
