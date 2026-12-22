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
 * @typedef {Object} Store
 * @property {(key: string, expiresAt: number, metadata?: Record<string, unknown>) => Promise<void>} add
 * @property {(key: string) => Promise<boolean>} has
 * @property {(key: string) => Promise<StoreRecord | null>} get
 * @property {(key: string) => Promise<void>} delete
 * @property {(filter: Record<string, unknown>) => Promise<number>} deleteAll
 * @property {(key: string, nowSec: number) => Promise<MarkUsedResult | null>} [markUsed]
 * @property {() => number} size
 * @property {number} [maxSize]   memory store only
 * @property {() => void} _stop
 */

import { createBoundedMap, isStoreFull } from './bounded-map.js';
import { isObject, isNonEmptyString, isFiniteNumber, isInteger } from './predicates.js';
import { assertRedisClient } from './redis-guard.js';
import { createRedisHelpers, detectDialect, evalScript } from './redis-helpers.js';
import { createSweeper } from './sweeper.js';
import { errorMessage } from './errors.js';

const nowSeconds = () => Math.floor(Date.now() / 1000);

const DEFAULT_MEMORY_MAX_SIZE = 1_000_000;

const familyOf = (/** @type {{ metadata?: Record<string, unknown> | null }} */ record) => {
  const id = record.metadata?.familyId;
  return isNonEmptyString(id) ? id : undefined;
};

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
  const maxSize = gc.maxSize ?? opts.maxSize ?? (evicting ? Infinity : DEFAULT_MEMORY_MAX_SIZE);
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
      try {
        put(key, { expiresAt, ...(metadata ? { metadata } : {}) });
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
      return records.get(key) ?? null;
    },
    async delete(key) {
      records.delete(key);
    },
    async deleteAll(filter) {
      if (!isObject(filter)) {
        throw fail('memory-store.deleteAll: filter must be an object of metadata key/value pairs');
      }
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
        return { swapped: false, record };
      }
      const updated = { ...record, metadata: { ...meta, usedAt: markNowSec } };
      put(key, updated);
      return { swapped: true, record: updated };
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
// Returns [swapped(0|1), raw] or nil when the key doesn't exist.
//
// The stamp is spliced onto the front of the stored JSON as a top-level
// `usedAt` field instead of decoding and re-encoding the record with cjson:
// cjson turns empty arrays into `{}`, prints numbers with 14 significant
// digits, and decodes `metadata: null` to a userdata value the script
// cannot index — every rotation would have silently rewritten the token
// payload kept in the metadata. `add` always writes `{"expiresAt":…`, so a
// record that starts with `{"usedAt":` has been stamped. KEEPTTL keeps the
// record's expiry.
const MARK_USED_LUA = `
local raw = redis.call('GET', KEYS[1])
if not raw then return nil end
if string.sub(raw, 1, 10) == '{"usedAt":' then
  return {0, raw}
end
local stamped = '{"usedAt":' .. ARGV[1] .. ',' .. string.sub(raw, 2)
redis.call('SET', KEYS[1], stamped, 'KEEPTTL')
return {1, stamped}
`;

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

  const build = (/** @type {string} */ key) => `${keyPrefix}${key}`;
  const helpers = createRedisHelpers(client, dialect);
  // Set of the full record keys of one family. The `~fam~` marker keeps it
  // apart from record keys, which are opaque token ids / hashes.
  const familyKey = (/** @type {string} */ id) => `${keyPrefix}~fam~${id}`;

  // The pre-index path: walk every key under the prefix. Still used for
  // filters without a `familyId` and for families written before the index.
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
  // no index (records written before it existed), so the caller can scan.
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
        for (const k of gone) {
          await helpers.srem(fKey, k);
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
        if (fam !== undefined) {
          // Index first: a crash between the two writes leaves a harmless
          // stale member, never an unindexed live record.
          await helpers.sadd(familyKey(fam), fullKey);
          await helpers.expireAtLeast(familyKey(fam), ttl * 1000);
        }
        if (dialect === 'ioredis') {
          await client.set(fullKey, payload, 'EX', ttl);
        } else {
          await client.set(fullKey, payload, { EX: ttl });
        }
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
      if (!isObject(filter)) {
        throw fail('redis-store.deleteAll: filter must be an object of metadata key/value pairs');
      }
      try {
        const fam = filter.familyId;
        if (isNonEmptyString(fam)) {
          const indexed = await indexedDelete(fam, filter);
          if (indexed !== null) {
            return indexed;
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
        const result = await evalScript(client, MARK_USED_LUA, [build(key)], [String(markNowSec)], dialect);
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
    size() {
      throw fail('redis-store.size: not supported — Redis has no cheap "count keys matching prefix" operation');
    },
    _stop() {
      /* nothing to clean up — TTL is native */
    },
  };
}
