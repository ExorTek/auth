/**
 * Shared indexed record store — primary key + secondary owner-index.
 *
 * Memory and Redis factories for the CRUD + index pattern used by
 * `@exortek/apikey`, `@exortek/magic-link`, the `@exortek/oauth2` server stores
 * and, for Redis, `@exortek/session` (its memory store has its own eviction
 * policy).
 *
 * Each consuming package wraps these factories and adds its own
 * domain-specific methods (revoke, consume, etc.). The factories
 * provide the common put/get/update/list + index management.
 */

import { StoreFullError, STORE_FULL } from './bounded-map.js';
import { isFunction, isString, isUndefined } from './predicates.js';
import { assertRedisClient, assertRedisCommands } from './redis-guard.js';
import { createRedisHelpers, evalScript } from './redis-helpers.js';
import { runStoreOp, StoreError, STORE_ERROR } from './store-error.js';
import { defaultWrap } from './asserts.js';

// Memory

/**
 * A stored record: the id and index fields are named by the config.
 *
 * @typedef {Record<string, any>} StoredRecord
 */

/**
 * @typedef {object} MemoryRecordStoreConfig
 * @property {string} idField         Primary key field name ('id' | 'sid').
 * @property {string} indexField      Secondary index field name ('userId' | 'email' | 'uid').
 * @property {'shallow' | 'deep' | 'none'} [copyStrategy='shallow']
 * @property {{ max: number, isReclaimable: (record: StoredRecord, now: number) => boolean, name: string }} [capacity]
 *   Cap on stored records. A new record beyond `max` first reclaims every record
 *   `isReclaimable` accepts (at most once a second), then is refused with a
 *   `StoreFullError`. Without `capacity` the store is unbounded.
 */

/**
 * @param {MemoryRecordStoreConfig} config
 * @returns {{
 *   put: (record: StoredRecord) => Promise<void>,
 *   getById: (id: string) => Promise<StoredRecord|null>,
 *   update: (id: string, patch: StoredRecord) => Promise<StoredRecord|null>,
 *   listByIndex: (indexValue: string) => Promise<StoredRecord[]>,
 *   delete: (id: string) => Promise<boolean>,
 *   mutate: (id: string, fn: (record: any) => boolean) => Promise<boolean>,
 *   mutateByIndex: (indexValue: string, fn: (record: any) => boolean, options?: { exceptId?: string }) => Promise<number>,
 *   sweep: (isDead: (record: any, now: number) => boolean) => number,
 *   _size: () => number,
 * }}
 */
export function createMemoryRecordStore(config) {
  const { idField, indexField, copyStrategy = 'shallow', capacity } = config;
  let lastFullSweep = 0;

  /** @type {Map<string, StoredRecord>} */
  const byId = new Map();
  /** @type {Map<string, Set<string>>} */
  const byIndex = new Map();

  /** @param {StoredRecord} record */
  function copy(record) {
    if (copyStrategy === 'deep') {
      return structuredClone(record);
    }
    if (copyStrategy === 'shallow') {
      return { ...record };
    }
    return record;
  }

  /**
   * @param {unknown} indexValue
   * @param {string} id
   */
  function addIndex(indexValue, id) {
    if (!isString(indexValue)) {
      return;
    }
    let set = byIndex.get(indexValue);
    if (!set) {
      set = new Set();
      byIndex.set(indexValue, set);
    }
    set.add(id);
  }

  /**
   * @param {unknown} indexValue
   * @param {string} id
   */
  function removeIndex(indexValue, id) {
    if (!isString(indexValue)) {
      return;
    }
    const set = byIndex.get(indexValue);
    if (!set) {
      return;
    }
    set.delete(id);
    if (set.size === 0) {
      byIndex.delete(indexValue);
    }
  }

  /** @param {string} id */
  function remove(id) {
    const record = byId.get(id);
    if (!record) {
      return false;
    }
    byId.delete(id);
    removeIndex(record[indexField], id);
    return true;
  }

  /** @param {(record: StoredRecord, now: number) => boolean} isDead */
  function sweep(isDead) {
    const now = Date.now();
    let removed = 0;
    for (const [id, record] of byId) {
      if (isDead(record, now)) {
        remove(id);
        removed += 1;
      }
    }
    return removed;
  }

  // At most one full scan a second, so a flood against a full store cannot
  // turn each request into an O(n) walk.
  function ensureRoom() {
    if (!capacity || byId.size < capacity.max) {
      return;
    }
    const now = Date.now();
    if (now - lastFullSweep >= 1000) {
      lastFullSweep = now;
      sweep(capacity.isReclaimable);
    }
    if (byId.size >= capacity.max) {
      throw new StoreFullError(
        STORE_FULL,
        `${capacity.name}: all ${capacity.max} records are live — refusing the new one (raise the cap or use a shared store)`,
        { details: { max: capacity.max } },
      );
    }
  }

  return {
    async put(record) {
      const id = /** @type {string} */ (record[idField]);
      const previous = byId.get(id);
      if (!previous) {
        ensureRoom();
      }
      // Overwriting a record under a different owner must drop the old
      // owner's index entry, or the old owner keeps listing it.
      if (previous && previous[indexField] !== record[indexField]) {
        removeIndex(previous[indexField], id);
      }
      byId.set(id, copy(record));
      addIndex(record[indexField], id);
    },

    async getById(id) {
      const record = byId.get(id);
      return record ? copy(record) : null;
    },

    async update(id, patch) {
      const existing = byId.get(id);
      if (!existing) {
        return null;
      }
      const oldIndex = existing[indexField];
      // Copy the patch like `put` copies a record, so arrays and objects the
      // caller passed in are not shared with the stored record.
      const next = { ...existing, ...copy(patch) };
      byId.set(id, next);
      if (!isUndefined(patch[indexField]) && patch[indexField] !== oldIndex) {
        removeIndex(oldIndex, id);
        addIndex(next[indexField], id);
      }
      return copy(next);
    },

    async listByIndex(indexValue) {
      const set = byIndex.get(indexValue);
      if (!set) {
        return [];
      }
      const out = [];
      for (const id of set) {
        const record = byId.get(id);
        if (record) {
          out.push(copy(record));
        }
      }
      return out;
    },

    async delete(id) {
      return remove(id);
    },

    // `mutate` / `mutateByIndex` hand `fn` the stored record itself. There is
    // no await between the read and the write, so a check-and-set inside `fn`
    // is atomic. `fn` returns whether it changed the record and must leave the
    // id and index fields alone (use `update` for those).
    async mutate(id, fn) {
      const record = byId.get(id);
      return record ? fn(record) === true : false;
    },

    async mutateByIndex(indexValue, fn, { exceptId } = {}) {
      let count = 0;
      for (const id of byIndex.get(indexValue) ?? []) {
        const record = byId.get(id);
        if (record && id !== exceptId && fn(record) === true) {
          count += 1;
        }
      }
      return count;
    },

    sweep,
    _size: () => byId.size,
  };
}

// Redis

// Write a record only if it still holds what the caller read (compare-and-set
// on the raw JSON). KEYS: record. ARGV: expected raw, new raw, TTL in ms ('' to
// keep the current expiry). Returns 1 when written, 0 when the record changed.
const UPDATE_IF_UNCHANGED_LUA = `
if redis.call('GET', KEYS[1]) ~= ARGV[1] then return 0 end
if ARGV[3] == '' then
  redis.call('SET', KEYS[1], ARGV[2], 'KEEPTTL')
else
  redis.call('SET', KEYS[1], ARGV[2], 'PX', ARGV[3])
end
return 1
`;

// A record that changes under every attempt is contended beyond reason.
const UPDATE_ATTEMPTS = 5;

/**
 * @typedef {object} RedisRecordStoreConfig
 * @property {string} kind               Store kind (e.g. `'sess'`, `'apikey'`). Namespaces the index
 *   sets, so two stores that share a `keyPrefix` never share an index.
 * @property {string} idField            Primary key field name.
 * @property {string} indexField         Secondary index field name.
 * @property {string} [keyPrefix='']
 * @property {boolean} [tombstones=false]
 * @property {string} [tombstonePrefix='rev:']
 * @property {string} [indexPrefix='u:']
 * @property {boolean} [ttl=false]       Whether records have TTL.
 * @property {boolean} [bestEffortIndexTtl=false]
 *   Ignore a failure to extend the index set's expiry instead of failing the
 *   write that triggered it.
 * @property {{ field: string, prefix?: string }} [touch]
 *   A numeric field (e.g. `lastUsedAt`) written by `touch(id, value)` to its
 *   own `<prefix><touch.prefix><id>` key (default prefix `lu:`) instead of
 *   rewriting the record, and merged into the record on every read (the
 *   larger value wins). Telemetry that updates on every request then never
 *   races a real update of the record.
 * @property {(record: StoredRecord, parsedTomb: StoredRecord) => StoredRecord} [applyTombstone]
 *   Required when `tombstones: true`. Receives the parsed record and
 *   the parsed tombstone — must mutate and return the record.
 * @property {'ioredis' | 'node-redis'} [dialect]  How `eval` and `SET` take their arguments. Detected
 *   from the client when omitted; give it for a wrapped client (metrics, tracing) that hides the driver.
 * @property {import('./asserts.js').WrapFn} [wrap]  Error factory for client validation.
 * @property {import('./store-error.js').WrapRuntimeFn} [wrapRuntime]  Error factory for driver failures.
 */

/**
 * @param {any} client  An ioredis or node-redis client.
 * @param {RedisRecordStoreConfig} config
 * `update` without `ttlMs` keeps the key's remaining expiry on a TTL store.
 *
 * @returns {{
 *   put: (record: StoredRecord, ttlMs?: number) => Promise<void>,
 *   getById: (id: string) => Promise<StoredRecord|null>,
 *   update: (id: string, patch: StoredRecord, ttlMs?: number | ((next: any) => number), current?: any) => Promise<StoredRecord|null>,
 *   listByIndex: (indexValue: string) => Promise<StoredRecord[]>,
 *   touch: (id: string, value: number, ttlMs?: number) => Promise<void>,
 *   readRecord: (id: string) => Promise<StoredRecord|null>,
 *   writeRecord: (record: StoredRecord, ttlMs?: number) => Promise<void>,
 *   writeTombstone: (id: string, data: StoredRecord, ttlMs?: number) => Promise<void>,
 *   revokeRecord: (record: any, data: StoredRecord, mutate: (record: any) => void, ttlMs?: number) => Promise<void>,
 *   claimTombstone: (id: string, data: StoredRecord, ttlMs?: number) => Promise<boolean>,
 *   fetchIndexRecords: (indexValue: string) => Promise<[string, StoredRecord|null][]>,
 *   indexSize: (indexValue: string) => Promise<number | null>,
 *   indexAdd: (indexValue: string, id: string, ttlMs?: number) => Promise<void>,
 *   indexRemove: (indexValue: string, id: string) => Promise<void>,
 *   helpers: ReturnType<typeof createRedisHelpers>,
 * }}
 */
export function createRedisRecordStore(client, config) {
  const wrap = config.wrap ?? defaultWrap;
  assertRedisClient(client, ['get', 'set', 'del'], wrap);

  const {
    kind,
    idField,
    indexField,
    keyPrefix = '',
    tombstones = false,
    tombstonePrefix = 'rev:',
    indexPrefix = 'u:',
    ttl = false,
    bestEffortIndexTtl = false,
    applyTombstone,
    touch,
  } = config;
  if (touch !== undefined && !(isString(touch?.field) && touch.field !== '')) {
    throw wrap('record-store: config.touch.field must be a non-empty string');
  }
  const touchPrefix = touch?.prefix ?? 'lu:';
  // The owner index is a set. A client without set commands would leave
  // every record unindexed, and "list / revoke all of an owner" would
  // silently find nothing.
  assertRedisCommands(
    client,
    [
      ['sadd', 'sAdd'],
      ['srem', 'sRem'],
      ['smembers', 'sMembers'],
    ],
    wrap,
  );
  // A TTL store expires its index sets with a script, or PTTL + PEXPIRE.
  // With `bestEffortIndexTtl` an index without expiry is accepted.
  if (ttl && !bestEffortIndexTtl && !isFunction(client.eval)) {
    try {
      assertRedisCommands(
        client,
        [
          ['pttl', 'pTTL'],
          ['pexpire', 'pExpire'],
        ],
        wrap,
      );
    } catch {
      throw wrap("record-store: client is missing 'eval()', or 'pttl()' and 'pexpire()' to expire the owner index");
    }
  }

  // Every command goes through these, so no driver error leaves the store raw.
  /**
   * @template {(...args: any[]) => any} F
   * @param {string} name
   * @param {F} command
   * @returns {F}
   */
  const guard = (name, command) =>
    /** @type {F} */ ((...args) => runStoreOp(`record-store.${name}`, config.wrapRuntime, () => command(...args)));
  if (config.dialect !== undefined && config.dialect !== 'ioredis' && config.dialect !== 'node-redis') {
    throw wrap("dialect must be 'ioredis' or 'node-redis'");
  }
  const raw = createRedisHelpers(client, config.dialect, wrap);
  const helpers = {
    ...raw,
    mget: guard('mget', raw.mget),
    sadd: guard('sadd', raw.sadd),
    srem: guard('srem', raw.srem),
    expireAtLeast: guard('expireAtLeast', raw.expireAtLeast),
    smembers: guard('smembers', raw.smembers),
    scard: guard('scard', raw.scard),
    setWithTTL: guard('setWithTTL', raw.setWithTTL),
    setPlain: guard('setPlain', raw.setPlain),
    setKeepTTL: guard('setKeepTTL', raw.setKeepTTL),
    setIfAbsent: guard('setIfAbsent', raw.setIfAbsent),
    claimOnce: guard('claimOnce', raw.claimOnce),
  };
  const get = guard('get', (/** @type {string} */ key) => client.get(key));
  // `SET key value NX` with no expiry, for stores whose records never expire.
  const setIfAbsentPlain = guard('setIfAbsent', async (/** @type {string} */ key, /** @type {string} */ value) => {
    const reply =
      raw.dialect === 'ioredis' ? await client.set(key, value, 'NX') : await client.set(key, value, { NX: true });
    return reply === 'OK';
  });
  const updateIfUnchanged = guard('update', (/** @type {string} */ key, /** @type {string[]} */ args) =>
    evalScript(client, UPDATE_IF_UNCHANGED_LUA, [key], args, raw.dialect),
  );
  const runtimeError = (/** @type {string} */ message) =>
    config.wrapRuntime ? config.wrapRuntime(message, { cause: undefined }) : new StoreError(STORE_ERROR, message);

  const rk = (/** @type {string} */ id) => `${keyPrefix}${id}`;
  const revk = (/** @type {string} */ id) => `${keyPrefix}${tombstonePrefix}${id}`;
  const touchk = (/** @type {string} */ id) => `${keyPrefix}${touchPrefix}${id}`;

  // The keys read with a record, in order: the record, its tombstone, its
  // touch key.
  const keysOf = (/** @type {string} */ id) => {
    const keys = [rk(id)];
    if (tombstones) {
      keys.push(revk(id));
    }
    if (touch) {
      keys.push(touchk(id));
    }
    return keys;
  };
  const stride = 1 + (tombstones ? 1 : 0) + (touch ? 1 : 0);

  /**
   * @param {StoredRecord | null} record
   * @param {unknown} rawTouch
   */
  function overlayTouch(record, rawTouch) {
    if (!record || !touch || rawTouch == null) {
      return record;
    }
    const value = Number(rawTouch);
    const current = record[touch.field];
    if (Number.isFinite(value) && !(typeof current === 'number' && current >= value)) {
      record[touch.field] = value;
    }
    return record;
  }

  /**
   * Decode the rows `keysOf` read for one record.
   *
   * @param {unknown[]} rows
   * @param {number} at  index of the record row
   */
  function decodeRows(rows, at) {
    const record = helpers.parseRecord(/** @type {any} */ (rows[at]));
    if (!record) {
      return null;
    }
    const withTomb = tombstones ? overlayTombstone(record, rows[at + 1]) : record;
    return touch ? overlayTouch(withTomb, rows[at + stride - 1]) : withTomb;
  }
  if (!isString(kind) || kind === '' || kind.includes(':')) {
    throw wrap('record-store: config.kind must be a non-empty string without ":"');
  }
  // `<prefix><indexPrefix><kind>:<value>`. Two stores given the same prefix
  // (session and API-key stores under one app prefix) used to share one
  // `<prefix><indexPrefix><value>` set and pruned each other's entries.
  const ik = (/** @type {string} */ indexValue) => `${keyPrefix}${indexPrefix}${kind}:${indexValue}`;
  // The set of an earlier version, still read (never written) so that index
  // entries written before the upgrade stay reachable. Drop with the next
  // major once those records have expired.
  const legacyIk = (/** @type {string} */ indexValue) => `${keyPrefix}${indexPrefix}${indexValue}`;

  /**
   * @param {StoredRecord | null} record
   * @param {unknown} rawTomb
   */
  function overlayTombstone(record, rawTomb) {
    if (!record || !rawTomb || !applyTombstone) {
      return record;
    }
    // An unreadable tombstone is still a tombstone: handing it on as empty data
    // keeps the record revoked rather than letting it back in.
    return applyTombstone(record, helpers.parseRecord(rawTomb) ?? {});
  }

  /** @param {string} id */
  async function readRecord(id) {
    if (stride > 1) {
      return decodeRows(await helpers.mget(keysOf(id)), 0);
    }
    return helpers.parseRecord(await get(rk(id)));
  }

  /**
   * Write the touch field of a record to its own key. Never reads or
   * rewrites the record.
   *
   * @param {string} id
   * @param {number} value
   * @param {number} [ttlMs]
   */
  async function touchRecord(id, value, ttlMs) {
    if (!touch) {
      throw wrap('record-store: touch() needs config.touch');
    }
    if (ttl && ttlMs !== undefined) {
      await helpers.setWithTTL(touchk(id), String(value), ttlMs);
    } else {
      await helpers.setPlain(touchk(id), String(value));
    }
  }

  /**
   * @param {StoredRecord} record
   * @param {number} [ttlMs]
   */
  async function writeRecord(record, ttlMs) {
    const value = JSON.stringify(record);
    if (ttl && ttlMs !== undefined) {
      await helpers.setWithTTL(rk(record[idField]), value, ttlMs);
    } else {
      await helpers.setPlain(rk(record[idField]), value);
    }
  }

  // An update with no explicit TTL keeps the key's remaining expiry
  // instead of clearing it. False when the record is gone (it expired or was
  // deleted after it was read); nothing is written then.
  /**
   * @param {StoredRecord} record
   * @param {number} [ttlMs]
   * @returns {Promise<boolean>}
   */
  async function rewriteRecord(record, ttlMs) {
    if (ttl && ttlMs === undefined) {
      return helpers.setKeepTTL(rk(record[idField]), JSON.stringify(record));
    }
    await writeRecord(record, ttlMs);
    return true;
  }

  /**
   * @param {string} id
   * @param {object} data
   * @param {number} [ttlMs]
   */
  async function writeTombstone(id, data, ttlMs) {
    const value = JSON.stringify(data);
    if (ttl && ttlMs !== undefined) {
      await helpers.setWithTTL(revk(id), value, ttlMs);
    } else {
      await helpers.setPlain(revk(id), value);
    }
  }

  // With `ttl` on, the index set lives as long as the longest-lived record it
  // lists; stale entries are pruned lazily, but the set itself must expire.
  /**
   * @param {string} indexValue
   * @param {string} id
   * @param {number} [ttlMs]
   */
  async function indexAdd(indexValue, id, ttlMs) {
    await helpers.sadd(ik(indexValue), id);
    if (ttl && ttlMs !== undefined) {
      try {
        await helpers.expireAtLeast(ik(indexValue), ttlMs);
      } catch (err) {
        if (!bestEffortIndexTtl) {
          throw err;
        }
      }
    }
  }

  // Tombstone first: should the rewrite fail, the record is already revoked.
  /**
   * @param {StoredRecord} record
   * @param {StoredRecord} data
   * @param {(record: StoredRecord) => void} mutate
   * @param {number} [ttlMs]
   */
  async function revokeRecord(record, data, mutate, ttlMs) {
    await writeTombstone(record[idField], data, ttlMs);
    mutate(record);
    await writeRecord(record, ttlMs);
  }

  // `SET … NX` on the tombstone key: of any number of concurrent callers,
  // across processes, exactly one gets `true`. Without `ttlMs` (or on a
  // store without TTLs) the tombstone never expires.
  /**
   * @param {string} id
   * @param {StoredRecord} data
   * @param {number} [ttlMs]
   */
  async function claimTombstone(id, data, ttlMs) {
    const value = JSON.stringify(data);
    if (ttl && ttlMs !== undefined) {
      return helpers.setIfAbsent(revk(id), value, ttlMs);
    }
    return setIfAbsentPlain(revk(id), value);
  }

  /**
   * @param {string} indexValue
   * @param {string} id
   */
  async function indexRemove(indexValue, id) {
    await Promise.all([helpers.srem(ik(indexValue), id), helpers.srem(legacyIk(indexValue), id)]);
  }

  /** @param {string} indexValue */
  async function fetchIndexRecords(indexValue) {
    const [current, legacy] = await Promise.all([
      helpers.smembers(ik(indexValue)),
      helpers.smembers(legacyIk(indexValue)),
    ]);
    const ids = [...new Set([...(current ?? []), ...(legacy ?? [])])];
    if (ids.length === 0) {
      return [];
    }
    const rows = await helpers.mget(ids.flatMap(keysOf));
    /** @type {[string, StoredRecord | null][]} */
    const pairs = [];
    for (let i = 0; i < ids.length; i++) {
      const record = helpers.parseRecord(rows[i * stride]);
      // A record that is not one of this store's (another store sharing the
      // prefix wrote it into the old shared set) is skipped, never pruned.
      if (record && record[idField] !== ids[i]) {
        pairs.push([ids[i], null]);
        continue;
      }
      // Gone, or re-put under another owner (`put` does not read the old
      // record, so it cannot unlink the old index entry itself) — prune the
      // stale entry and never hand the record to this owner.
      if (!record || record[indexField] !== indexValue) {
        await indexRemove(indexValue, ids[i]);
        pairs.push([ids[i], null]);
        continue;
      }
      pairs.push([ids[i], decodeRows(rows, i * stride)]);
    }
    return pairs;
  }

  /** Size of an index set, stale entries included; `null` if the client has no SCARD. */
  /** @param {string} indexValue */
  async function indexSize(indexValue) {
    const [current, legacy] = await Promise.all([helpers.scard(ik(indexValue)), helpers.scard(legacyIk(indexValue))]);
    return current === null || legacy === null ? null : current + legacy;
  }

  return {
    // Independent writes, sent together. Should only one land, the index
    // entry is pruned on the next read.
    async put(record, ttlMs) {
      await Promise.all([
        writeRecord(record, ttlMs),
        isString(record[indexField]) ? indexAdd(record[indexField], record[idField], ttlMs) : undefined,
      ]);
    },

    async getById(id) {
      return readRecord(id);
    },

    async update(id, patch, ttl_, current) {
      // `current` is what the caller just read; revocations live in their own
      // key, so writing over a stale copy cannot undo one.
      const given = current !== undefined && current?.[idField] === id;
      let existing;
      let next;
      let ttlMs;
      if (given || !isFunction(client.eval)) {
        existing = given ? current : await readRecord(id);
        if (!existing) {
          return null;
        }
        next = { ...existing, ...patch };
        ttlMs = isFunction(ttl_) ? ttl_(next) : ttl_;
        if (!(await rewriteRecord(next, ttlMs))) {
          return null;
        }
      } else {
        // Read, merge, and write back only if nobody wrote in between; else
        // read again. Two updates that cross (a scope change and a rehash)
        // both land instead of the later one undoing the earlier.
        let written = false;
        for (let attempt = 0; attempt < UPDATE_ATTEMPTS && !written; attempt++) {
          const rows = await helpers.mget(keysOf(id));
          existing = decodeRows(rows, 0);
          if (!existing) {
            return null;
          }
          next = { ...existing, ...patch };
          ttlMs = isFunction(ttl_) ? ttl_(next) : ttl_;
          const args = [
            String(rows[0]),
            JSON.stringify(next),
            ttl && ttlMs !== undefined ? String(Math.max(1, Math.floor(ttlMs))) : '',
          ];
          written = Number(await updateIfUnchanged(rk(id), args)) === 1;
        }
        if (!written) {
          throw runtimeError(`record-store.update: ${id} changed on every one of ${UPDATE_ATTEMPTS} attempts`);
        }
      }
      const oldIndex = existing[indexField];
      if (!isUndefined(patch[indexField]) && patch[indexField] !== oldIndex) {
        if (isString(oldIndex)) {
          await indexRemove(oldIndex, id);
        }
        if (isString(next[indexField])) {
          await indexAdd(next[indexField], id, ttlMs);
        }
      }
      return next;
    },

    async listByIndex(indexValue) {
      const pairs = await fetchIndexRecords(indexValue);
      return /** @type {StoredRecord[]} */ (pairs.map(([, r]) => r).filter(r => r !== null));
    },

    touch: touchRecord,
    readRecord,
    writeRecord,
    writeTombstone,
    revokeRecord,
    claimTombstone,
    fetchIndexRecords,
    indexSize,
    indexAdd,
    indexRemove,
    helpers,
  };
}
