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
import { assertRedisClient } from './redis-guard.js';
import { createRedisHelpers } from './redis-helpers.js';
import { runStoreOp } from './store-error.js';

// Memory

/**
 * @typedef {object} MemoryRecordStoreConfig
 * @property {string} idField         Primary key field name ('id' | 'sid').
 * @property {string} indexField      Secondary index field name ('userId' | 'email' | 'uid').
 * @property {'shallow' | 'deep' | 'none'} [copyStrategy='shallow']
 * @property {{ max: number, isReclaimable: (record: object, now: number) => boolean, name: string }} [capacity]
 *   Cap on stored records. A new record beyond `max` first reclaims every record
 *   `isReclaimable` accepts (at most once a second), then is refused with a
 *   `StoreFullError`. Without `capacity` the store is unbounded.
 */

/**
 * @param {MemoryRecordStoreConfig} config
 * @returns {{
 *   put: (record: object) => Promise<void>,
 *   getById: (id: string) => Promise<object|null>,
 *   update: (id: string, patch: object) => Promise<object|null>,
 *   listByIndex: (indexValue: string) => Promise<object[]>,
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

  /** @type {Map<string, object>} */
  const byId = new Map();
  /** @type {Map<string, Set<string>>} */
  const byIndex = new Map();

  function copy(record) {
    if (copyStrategy === 'deep') {
      return structuredClone(record);
    }
    if (copyStrategy === 'shallow') {
      return { ...record };
    }
    return record;
  }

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

  function remove(id) {
    const record = byId.get(id);
    if (!record) {
      return false;
    }
    byId.delete(id);
    removeIndex(record[indexField], id);
    return true;
  }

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
      const id = record[idField];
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
      const next = { ...existing, ...patch };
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

/**
 * @typedef {object} RedisRecordStoreConfig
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
 * @property {(record: object, parsedTomb: object) => object} [applyTombstone]
 *   Required when `tombstones: true`. Receives the parsed record and
 *   the parsed tombstone — must mutate and return the record.
 * @property {import('./asserts.js').WrapFn} [wrap]  Error factory for client validation.
 * @property {import('./store-error.js').WrapRuntimeFn} [wrapRuntime]  Error factory for driver failures.
 */

/**
 * @param {object} client
 * @param {RedisRecordStoreConfig} config
 * @returns {{
 *   put: (record: object, ttlMs?: number) => Promise<void>,
 *   getById: (id: string) => Promise<object|null>,
 *   update: (id: string, patch: object, ttlMs?: number | ((next: any) => number), current?: any) => Promise<object|null>,  without `ttlMs` a TTL store keeps the key's remaining expiry
 *   listByIndex: (indexValue: string) => Promise<object[]>,
 *   readRecord: (id: string) => Promise<object|null>,
 *   writeRecord: (record: object, ttlMs?: number) => Promise<void>,
 *   writeTombstone: (id: string, data: object, ttlMs?: number) => Promise<void>,
 *   revokeRecord: (record: any, data: object, mutate: (record: any) => void, ttlMs?: number) => Promise<void>,
 *   claimTombstone: (id: string, data: object, ttlMs: number) => Promise<boolean>,
 *   fetchIndexRecords: (indexValue: string) => Promise<[string, object|null][]>,
 *   indexSize: (indexValue: string) => Promise<number | null>,
 *   indexAdd: (indexValue: string, id: string, ttlMs?: number) => Promise<void>,
 *   indexRemove: (indexValue: string, id: string) => Promise<void>,
 *   helpers: ReturnType<typeof createRedisHelpers>,
 * }}
 */
export function createRedisRecordStore(client, config) {
  const wrap = config.wrap ?? (msg => new TypeError(msg));
  assertRedisClient(client, ['get', 'set', 'del'], wrap);

  const {
    idField,
    indexField,
    keyPrefix = '',
    tombstones = false,
    tombstonePrefix = 'rev:',
    indexPrefix = 'u:',
    ttl = false,
    bestEffortIndexTtl = false,
    applyTombstone,
  } = config;

  // Every command goes through these, so no driver error leaves the store raw.
  const guard =
    (name, command) =>
    (...args) =>
      runStoreOp(`record-store.${name}`, config.wrapRuntime, () => command(...args));
  const raw = createRedisHelpers(client);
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
  };
  const get = guard('get', key => client.get(key));

  const rk = id => `${keyPrefix}${id}`;
  const revk = id => `${keyPrefix}${tombstonePrefix}${id}`;
  const ik = indexValue => `${keyPrefix}${indexPrefix}${indexValue}`;

  function overlayTombstone(record, rawTomb) {
    if (!record || !rawTomb || !applyTombstone) {
      return record;
    }
    // An unreadable tombstone is still a tombstone: handing it on as empty data
    // keeps the record revoked rather than letting it back in.
    return applyTombstone(record, helpers.parseRecord(rawTomb) ?? {});
  }

  async function readRecord(id) {
    if (tombstones) {
      const [rawRecord, rawTomb] = await helpers.mget([rk(id), revk(id)]);
      const record = helpers.parseRecord(rawRecord);
      return record ? overlayTombstone(record, rawTomb) : null;
    }
    return helpers.parseRecord(await get(rk(id)));
  }

  async function writeRecord(record, ttlMs) {
    const value = JSON.stringify(record);
    if (ttl && ttlMs !== undefined) {
      await helpers.setWithTTL(rk(record[idField]), value, ttlMs);
    } else {
      await helpers.setPlain(rk(record[idField]), value);
    }
  }

  // An update with no explicit TTL keeps the key's remaining expiry
  // instead of clearing it.
  async function rewriteRecord(record, ttlMs) {
    if (ttl && ttlMs === undefined) {
      await helpers.setKeepTTL(rk(record[idField]), JSON.stringify(record));
      return;
    }
    await writeRecord(record, ttlMs);
  }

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
  async function revokeRecord(record, data, mutate, ttlMs) {
    await writeTombstone(record[idField], data, ttlMs);
    mutate(record);
    await writeRecord(record, ttlMs);
  }

  // `SET … NX` on the tombstone key: of any number of concurrent callers,
  // across processes, exactly one gets `true`.
  async function claimTombstone(id, data, ttlMs) {
    return helpers.setIfAbsent(revk(id), JSON.stringify(data), ttlMs);
  }

  async function indexRemove(indexValue, id) {
    await helpers.srem(ik(indexValue), id);
  }

  async function fetchIndexRecords(indexValue) {
    const ids = await helpers.smembers(ik(indexValue));
    if (!ids || ids.length === 0) {
      return [];
    }
    const keys = [];
    for (const id of ids) {
      keys.push(rk(id));
      if (tombstones) {
        keys.push(revk(id));
      }
    }
    const rows = await helpers.mget(keys);
    const stride = tombstones ? 2 : 1;
    const pairs = [];
    for (let i = 0; i < ids.length; i++) {
      const raw = rows[i * stride];
      const rawTomb = tombstones ? rows[i * stride + 1] : null;
      const record = helpers.parseRecord(raw);
      // Gone, or re-put under another owner (`put` does not read the old
      // record, so it cannot unlink the old index entry itself) — prune the
      // stale entry and never hand the record to this owner.
      if (!record || record[indexField] !== indexValue) {
        await indexRemove(indexValue, ids[i]);
        pairs.push([ids[i], null]);
        continue;
      }
      pairs.push([ids[i], overlayTombstone(record, rawTomb)]);
    }
    return pairs;
  }

  /** Size of an index set, stale entries included; `null` if the client has no SCARD. */
  async function indexSize(indexValue) {
    return helpers.scard(ik(indexValue));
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
      const existing = current !== undefined && current?.[idField] === id ? current : await readRecord(id);
      if (!existing) {
        return null;
      }
      const oldIndex = existing[indexField];
      const next = { ...existing, ...patch };
      const ttlMs = isFunction(ttl_) ? ttl_(next) : ttl_;
      await rewriteRecord(next, ttlMs);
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
      return pairs.filter(([, r]) => r !== null).map(([, r]) => r);
    },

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
