import { describe, test } from 'node:test';
import assert from 'node:assert/strict';

import { createMemoryRecordStore, createRedisRecordStore } from '../src/record-store.js';

// Memory

describe('createMemoryRecordStore', () => {
  test('put + getById round-trip with shallow copy', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    const rec = { id: 'k1', userId: 'u1', name: 'Test' };
    await store.put(rec);
    const got = await store.getById('k1');
    assert.deepEqual(got, rec);
    // shallow copy — mutation doesn't leak
    got.name = 'Changed';
    assert.equal((await store.getById('k1')).name, 'Test');
  });

  test('put under a new owner drops the old index entry', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.put({ id: 'k1', userId: 'u2' });
    assert.deepEqual(await store.listByIndex('u1'), []);
    assert.equal((await store.listByIndex('u2')).length, 1);
  });

  test('put + getById with deep copy', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'email', copyStrategy: 'deep' });
    const rec = { id: 'k1', email: 'a@b.com', meta: { x: 1 } };
    await store.put(rec);
    // mutate the original — should not affect stored copy
    rec.meta.x = 99;
    assert.equal((await store.getById('k1')).meta.x, 1);
  });

  test('update with deep copy — caller mutation of the patch does not leak', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId', copyStrategy: 'deep' });
    await store.put({ id: 'k1', userId: 'u1', scopes: ['read', 'admin'], meta: { plan: 'free' } });
    const scopes = ['read'];
    const meta = { plan: 'free' };
    await store.update('k1', { scopes, meta });
    scopes.push('admin');
    meta.plan = 'enterprise';
    const got = await store.getById('k1');
    assert.deepEqual(got.scopes, ['read']);
    assert.deepEqual(got.meta, { plan: 'free' });
  });

  test('put stores shallow copy — caller mutation does not leak', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId', copyStrategy: 'shallow' });
    const rec = { id: 'k1', userId: 'u1', name: 'Original' };
    await store.put(rec);
    rec.name = 'Mutated';
    assert.equal((await store.getById('k1')).name, 'Original');
  });

  test('getById: unknown id → null', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    assert.equal(await store.getById('nope'), null);
  });

  test('update: merges patch and returns updated record', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1', name: 'Old' });
    const updated = await store.update('k1', { name: 'New' });
    assert.equal(updated.name, 'New');
    assert.equal((await store.getById('k1')).name, 'New');
  });

  test('update: unknown id → null', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    assert.equal(await store.update('nope', { name: 'x' }), null);
  });

  test('update: re-indexes when indexField changes', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.update('k1', { userId: 'u2' });
    assert.deepEqual(await store.listByIndex('u1'), []);
    assert.equal((await store.listByIndex('u2')).length, 1);
  });

  test('listByIndex: returns all records for the index value', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.put({ id: 'k2', userId: 'u1' });
    await store.put({ id: 'k3', userId: 'u2' });
    const list = await store.listByIndex('u1');
    assert.equal(list.length, 2);
    assert.deepEqual(list.map(r => r.id).sort(), ['k1', 'k2']);
  });

  test('listByIndex: unknown index → empty array', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    assert.deepEqual(await store.listByIndex('nobody'), []);
  });

  test('delete removes the record and its index entry', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1' });
    assert.equal(await store.delete('k1'), true);
    assert.equal(await store.delete('k1'), false);
    assert.deepEqual(await store.listByIndex('u1'), []);
    assert.equal(store._size(), 0);
  });

  test('mutate changes the stored record in place and reports what fn did', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId', copyStrategy: 'deep' });
    await store.put({ id: 'k1', userId: 'u1', uses: 0 });
    assert.equal(
      await store.mutate('k1', r => {
        r.uses += 1;
        return true;
      }),
      true,
    );
    assert.equal((await store.getById('k1')).uses, 1);
    assert.equal(await store.mutate('k1', () => false), false);
    assert.equal(await store.mutate('nope', () => true), false);
  });

  test('mutateByIndex counts changed records and skips exceptId', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.put({ id: 'k2', userId: 'u1' });
    await store.put({ id: 'k3', userId: 'u2' });
    const mark = r => {
      r.off = true;
      return true;
    };
    assert.equal(await store.mutateByIndex('u1', mark, { exceptId: 'k1' }), 1);
    assert.equal((await store.getById('k1')).off, undefined);
    assert.equal((await store.getById('k2')).off, true);
    assert.equal((await store.getById('k3')).off, undefined);
    assert.equal(await store.mutateByIndex('nobody', mark), 0);
  });

  test('capacity: reclaims dead records first, then refuses only new ids', async () => {
    const store = createMemoryRecordStore({
      idField: 'id',
      indexField: 'userId',
      capacity: { max: 2, name: 't', isReclaimable: r => r.dead === true },
    });
    await store.put({ id: 'k1', userId: 'u1', dead: true });
    await store.put({ id: 'k2', userId: 'u1' });
    await store.put({ id: 'k3', userId: 'u1' });
    assert.equal(await store.getById('k1'), null);
    await assert.rejects(store.put({ id: 'k4', userId: 'u1' }), err => err.code === 'STORE_FULL');
    await store.put({ id: 'k2', userId: 'u1', name: 'overwrite' });
    assert.equal(store._size(), 2);
  });

  test('sweep removes what isDead accepts, index entries included', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    await store.put({ id: 'k1', userId: 'u1', dead: true });
    await store.put({ id: 'k2', userId: 'u1' });
    assert.equal(
      store.sweep(r => r.dead === true),
      1,
    );
    assert.deepEqual(
      (await store.listByIndex('u1')).map(r => r.id),
      ['k2'],
    );
  });

  test('_size tracks entries', async () => {
    const store = createMemoryRecordStore({ idField: 'id', indexField: 'userId' });
    assert.equal(store._size(), 0);
    await store.put({ id: 'k1', userId: 'u1' });
    assert.equal(store._size(), 1);
  });

  test('works with sid as idField', async () => {
    const store = createMemoryRecordStore({ idField: 'sid', indexField: 'uid' });
    await store.put({ sid: 's1', uid: 'u1' });
    const got = await store.getById('s1');
    assert.equal(got.sid, 's1');
  });
});

// Redis

function createFakeRedisClient(extra = {}) {
  const data = new Map();
  const sets = new Map();
  const calls = [];
  return {
    async get(key) {
      return data.get(key) ?? null;
    },
    async set(key, value, ...opts) {
      data.set(key, value);
      calls.push(opts);
    },
    async del(key) {
      data.delete(key);
    },
    async sadd(key, member) {
      if (!sets.has(key)) sets.set(key, new Set());
      sets.get(key).add(member);
    },
    async srem(key, member) {
      const s = sets.get(key);
      if (s) s.delete(member);
    },
    async smembers(key) {
      return [...(sets.get(key) ?? [])];
    },
    async mget(...keys) {
      return keys.map(k => data.get(k) ?? null);
    },
    _data: data,
    _sets: sets,
    _setOptions: calls,
    // How the stores recognise node-redis; `extra` may make it ioredis.
    isOpen: true,
    ...extra,
  };
}

describe('createRedisRecordStore', () => {
  test('put + getById without tombstones', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'ak:' });
    await store.put({ id: 'k1', userId: 'u1', name: 'Test' });
    const got = await store.getById('k1');
    assert.equal(got.name, 'Test');
    // verify index
    assert.deepEqual(await client.smembers('ak:u:t:u1'), ['k1']);
  });

  test('the index set expires with its records and is never shortened', async () => {
    const ttls = new Map();
    const client = createFakeRedisClient({
      async pttl(key) {
        return ttls.get(key) ?? -1;
      },
      async pexpire(key, ms) {
        ttls.set(key, ms);
      },
    });
    const store = createRedisRecordStore(client, {
      kind: 't',
      idField: 'id',
      indexField: 'email',
      keyPrefix: 'ml:',
      ttl: true,
    });
    await store.put({ id: 'a', email: 'x@y.z' }, 60_000);
    assert.equal(ttls.get('ml:u:t:x@y.z'), 60_000);
    await store.put({ id: 'b', email: 'x@y.z' }, 10_000);
    assert.equal(ttls.get('ml:u:t:x@y.z'), 60_000, 'a shorter record must not shorten the index');
    await store.put({ id: 'c', email: 'x@y.z' }, 120_000);
    assert.equal(ttls.get('ml:u:t:x@y.z'), 120_000);
  });

  test('without ttl the index set is left alone', async () => {
    const ttls = new Map();
    const client = createFakeRedisClient({
      async pttl() {
        return -1;
      },
      async pexpire(key, ms) {
        ttls.set(key, ms);
      },
    });
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'email', keyPrefix: 'ak:' });
    await store.put({ id: 'a', email: 'x@y.z' });
    assert.equal(ttls.size, 0);
  });

  test('put + getById with tombstones', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, {
      kind: 't',
      idField: 'id',
      indexField: 'userId',
      keyPrefix: 'ak:',
      tombstones: true,
      applyTombstone(record, tomb) {
        record.revokedAt = tomb.at;
        return record;
      },
    });
    await store.put({ id: 'k1', userId: 'u1' });
    // no tombstone → clean record
    let got = await store.getById('k1');
    assert.equal(got.revokedAt, undefined);
    // write tombstone
    await store.writeTombstone('k1', { at: 123 });
    got = await store.getById('k1');
    assert.equal(got.revokedAt, 123);
  });

  test('update: merges patch', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'p:' });
    await store.put({ id: 'k1', userId: 'u1', name: 'Old' });
    const updated = await store.update('k1', { name: 'New' });
    assert.equal(updated.name, 'New');
  });

  test('put under a new owner hides the record from the old owner', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'p:' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.put({ id: 'k1', userId: 'u2' });
    assert.deepEqual(await store.fetchIndexRecords('u1'), [['k1', null]]);
    assert.deepEqual(await client.smembers('p:u:t:u1'), [], 'stale entry pruned');
    assert.deepEqual(await store.listByIndex('u1'), []);
    assert.equal((await store.listByIndex('u2')).length, 1);
  });

  test('update: re-indexes when indexField changes', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'p:' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.update('k1', { userId: 'u2' });
    assert.deepEqual(await client.smembers('p:u:t:u1'), []);
    assert.deepEqual(await client.smembers('p:u:t:u2'), ['k1']);
  });

  test('listByIndex: returns records and prunes dead index entries', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'p:' });
    await store.put({ id: 'k1', userId: 'u1' });
    await store.put({ id: 'k2', userId: 'u1' });
    // delete k2's record directly to simulate expiry
    await client.del('p:k2');
    const list = await store.listByIndex('u1');
    assert.equal(list.length, 1);
    assert.equal(list[0].id, 'k1');
    // k2 pruned from index
    assert.deepEqual((await client.smembers('p:u:t:u1')).sort(), ['k1']);
  });

  test('fetchIndexRecords: returns id-record pairs', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', keyPrefix: 'p:' });
    await store.put({ id: 'k1', userId: 'u1' });
    const pairs = await store.fetchIndexRecords('u1');
    assert.equal(pairs.length, 1);
    assert.equal(pairs[0][0], 'k1');
    assert.equal(pairs[0][1].id, 'k1');
  });

  test('custom indexPrefix and tombstonePrefix', async () => {
    const client = createFakeRedisClient();
    const store = createRedisRecordStore(client, {
      kind: 't',
      idField: 'id',
      indexField: 'email',
      keyPrefix: 'ml:',
      indexPrefix: 'e:',
      tombstonePrefix: 't:',
      tombstones: true,
      applyTombstone(rec) {
        rec.dead = true;
        return rec;
      },
    });
    await store.put({ id: 'k1', email: 'a@b.com' });
    assert.deepEqual(await client.smembers('ml:e:t:a@b.com'), ['k1']);
    await store.writeTombstone('k1', { at: 1 });
    assert.ok(client._data.has('ml:t:k1'));
  });

  test('update without ttlMs keeps the key expiry on a TTL store (both dialects)', async () => {
    const expiry = { pttl: async () => -1, pexpire: async () => 1 };
    for (const [extra, expected] of [
      [{ status: 'ready' }, ['KEEPTTL', 'XX']],
      [{}, [{ KEEPTTL: true, XX: true }]],
    ]) {
      const client = createFakeRedisClient({ ...expiry, ...extra });
      const store = createRedisRecordStore(client, { kind: 't', idField: 'id', indexField: 'userId', ttl: true });
      await store.put({ id: 'k1', userId: 'u1' }, 60_000);
      await store.update('k1', { used: true });
      assert.deepEqual(client._setOptions.at(-1), expected);
      await store.update('k1', { used: true }, 5_000);
      assert.notDeepEqual(client._setOptions.at(-1), expected);
    }
  });
});

describe('createRedisRecordStore — session needs', () => {
  function client() {
    const kv = new Map();
    const sets = new Map();
    return {
      kv,
      sets,
      async get(k) {
        return kv.get(k) ?? null;
      },
      async set(k, v, options) {
        if (options?.NX && kv.has(k)) {
          return null;
        }
        kv.set(k, v);
        return 'OK';
      },
      async del(k) {
        return kv.delete(k) ? 1 : 0;
      },
      async mGet(keys) {
        return keys.map(k => kv.get(k) ?? null);
      },
      async sAdd(k, m) {
        sets.set(k, (sets.get(k) ?? new Set()).add(m));
      },
      async sRem(k, m) {
        sets.get(k)?.delete(m);
      },
      async sMembers(k) {
        return [...(sets.get(k) ?? [])];
      },
      async pTTL() {
        return -1;
      },
      async pExpire() {
        return 1;
      },
    };
  }
  const config = {
    kind: 't',
    idField: 'id',
    indexField: 'owner',
    ttl: true,
    tombstones: true,
    applyTombstone: record => ({ ...record, revoked: true }),
  };

  test('update takes the current record and derives the TTL from the result', async () => {
    const redis = client();
    const store = createRedisRecordStore(redis, config);
    await store.put({ id: 'a', owner: 'u', n: 1 }, 1000);
    const current = await store.getById('a');
    redis.mGet = async () => assert.fail('current record must not be re-read');
    let seen;
    const next = await store.update('a', { n: 2 }, record => ((seen = record.n), 5000), current);
    assert.equal(next.n, 2);
    assert.equal(seen, 2);
  });

  test('revokeRecord writes the tombstone, then the mutated record', async () => {
    const redis = client();
    const store = createRedisRecordStore(redis, config);
    await store.put({ id: 'a', owner: 'u' }, 1000);
    const record = await store.getById('a');
    await store.revokeRecord(record, { reason: 'x' }, r => (r.reason = 'x'), 1000);
    assert.equal(JSON.parse(redis.kv.get('rev:a')).reason, 'x');
    assert.equal(JSON.parse(redis.kv.get('a')).reason, 'x');
  });

  test('claimTombstone succeeds once', async () => {
    const store = createRedisRecordStore(client(), config);
    assert.equal(await store.claimTombstone('a', {}, 1000), true);
    assert.equal(await store.claimTombstone('a', {}, 1000), false);
  });

  test('claimTombstone without a TTL succeeds once and sets no expiry', async () => {
    const redis = client();
    const seen = [];
    const set = redis.set;
    redis.set = async (k, v, options) => (seen.push(options), set(k, v, options));
    const store = createRedisRecordStore(redis, { ...config, ttl: false });
    assert.equal(await store.claimTombstone('a', { at: 1 }), true);
    assert.equal(await store.claimTombstone('a', { at: 2 }), false);
    assert.deepEqual(seen, [{ NX: true }, { NX: true }]);
    assert.equal(JSON.parse(redis.kv.get('rev:a')).at, 1);
  });

  test('bestEffortIndexTtl: a failing expiry bump does not fail the write', async () => {
    const redis = client();
    redis.eval = async () => {
      throw new Error('NOPERM');
    };
    await createRedisRecordStore(redis, { ...config, bestEffortIndexTtl: true }).put({ id: 'a', owner: 'u' }, 1000);
    await assert.rejects(createRedisRecordStore(redis, config).put({ id: 'b', owner: 'u' }, 1000));
  });
});
