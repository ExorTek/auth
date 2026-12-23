import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createMemoryRegistryStore, createRedisRegistryStore } from '../src/registry-store.js';
import { createFakeRedis } from '../test-helpers/fake-redis.js';
import { assertStoreIsolation } from '../test-helpers/store-contract.js';

// A minimal typed error stand-in for the package error classes.
class StoreError extends Error {
  constructor(code, message, extra) {
    super(message, extra);
    this.code = code;
  }
}
const CODE = 'STORE_ERROR';
const binding = {
  StoreError,
  storeErrorCode: CODE,
  parseIntervalSeconds: () => 300,
};

const future = () => Math.floor(Date.now() / 1000) + 60;

test('memory: add / has / get / delete roundtrip', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('a', future(), { fam: 'x' });
  assert.equal(await store.has('a'), true);
  assert.equal((await store.get('a')).metadata.fam, 'x');
  await store.delete('a');
  assert.equal(await store.has('a'), false);
  assert.equal(await store.get('a'), null);
});

test('memory: expiry is enforced on read', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('past', Math.floor(Date.now() / 1000) - 1);
  assert.equal(await store.has('past'), false);
  assert.equal(store.size(), 0); // evicted on read
});

test('memory: deleteAll matches on metadata', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('a', future(), { fam: 'x' });
  await store.add('b', future(), { fam: 'x' });
  await store.add('c', future(), { fam: 'y' });
  assert.equal(await store.deleteAll({ fam: 'x' }), 2);
  assert.equal(store.size(), 1);
});

test('memory: markUsed stamps usedAt once (CAS)', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('r', future());
  const first = await store.markUsed('r', 111);
  assert.equal(first.swapped, true);
  assert.equal(first.record.metadata.usedAt, 111);
  const second = await store.markUsed('r', 222);
  assert.equal(second.swapped, false);
  assert.equal(second.record.metadata.usedAt, 111);
});

// The shape token-pair writes for a refresh token that was not rotated yet.
const unused = familyId => ({ familyId, payload: {}, usedAt: null });

const lru = maxSize => createMemoryRegistryStore(binding, { gc: { strategy: 'lru', maxSize } });

const rejectsFull = (store, key) =>
  assert.rejects(
    () => store.add(key, future()),
    err => err instanceof StoreError && err.code === CODE && /store is full/.test(err.message),
  );

test('memory: lru evicts the oldest unused refresh record past the cap', async () => {
  const store = lru(2);
  await store.add('a', future(), unused('x'));
  await store.add('b', future(), unused('y'));
  await store.add('c', future(), unused('z'));
  assert.equal(store.size(), 2);
  assert.equal(await store.has('a'), false); // oldest dropped
  assert.equal(await store.deleteAll({ familyId: 'x' }), 0);
  store._stop();
});

test('memory: lru never evicts a live blacklist entry; a full store refuses the new one', async () => {
  const store = lru(2);
  await store.add('jti-1', future());
  await store.add('jti-2', future(), { userId: 'u1' });
  await rejectsFull(store, 'jti-3');
  assert.equal(await store.has('jti-1'), true);
  assert.equal(await store.has('jti-2'), true);
  await store.add('jti-1', future()); // overwriting an existing key is not growth
  store._stop();
});

test('memory: lru keeps tombstones and used refresh records, evicts around them', async () => {
  const store = lru(3);
  await store.add('fam-revoked:x', future(), { revoked: true });
  await store.add('used', future(), unused('y'));
  await store.markUsed('used', 111);
  await store.add('idle', future(), unused('z'));
  await store.add('jti', future());
  assert.equal(await store.has('idle'), false);
  assert.equal(await store.has('fam-revoked:x'), true);
  assert.equal(await store.has('used'), true);
  assert.equal(await store.has('jti'), true);
  await rejectsFull(store, 'jti-2');
  store._stop();
});

test('memory: a full lru store reclaims expired blacklist entries', async () => {
  const store = lru(1);
  await store.add('gone', Math.floor(Date.now() / 1000) - 1);
  await store.add('new', future());
  assert.equal(await store.has('new'), true);
  store._stop();
});

test('memory: a maxSize that is not a positive integer is refused', () => {
  for (const maxSize of [0, -1, 1.5, '10']) {
    assert.throws(
      () => createMemoryRegistryStore(binding, { maxSize, gc: { strategy: 'lazy' } }),
      err => err instanceof StoreError && err.code === CODE,
    );
  }
});

test('memory: invalid input throws the bound StoreError', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await assert.rejects(
    () => store.add('', future()),
    err => err instanceof StoreError && err.code === CODE,
  );
  await assert.rejects(
    () => store.add('k', NaN),
    err => err instanceof StoreError,
  );
});

test('memory: deleteAll by familyId matches the family and honours extra filter keys', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('a', future(), { familyId: 'x', kind: 'refresh' });
  await store.add('b', future(), { familyId: 'x', kind: 'tomb' });
  await store.add('c', future(), { familyId: 'y', kind: 'refresh' });
  assert.equal(await store.deleteAll({ familyId: 'x', kind: 'refresh' }), 1);
  assert.equal(await store.has('b'), true);
  assert.equal(await store.deleteAll({ familyId: 'x' }), 1);
  assert.equal(await store.has('c'), true);
  assert.equal(await store.deleteAll({ familyId: 'x' }), 0);
});

test('memory: the family index follows overwrite, delete and expiry', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('a', future(), { familyId: 'x' });
  await store.add('a', future(), { familyId: 'y' }); // moves family
  assert.equal(await store.deleteAll({ familyId: 'x' }), 0);
  assert.equal(await store.has('a'), true);
  await store.delete('a');
  assert.equal(await store.deleteAll({ familyId: 'y' }), 0);
  await store.add('old', Math.floor(Date.now() / 1000) - 1, { familyId: 'z' });
  assert.equal(await store.has('old'), false);
  assert.equal(await store.deleteAll({ familyId: 'z' }), 0);
});

test('memory: deleteAll({ familyId }) cost does not grow with store size', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' }, maxSize: 400_000 });
  const exp = future();
  await store.add('probe', exp, { familyId: 'probe' });
  const time = async () => {
    const t = process.hrtime.bigint();
    for (let i = 0; i < 200; i++) {
      await store.add(`p${i}`, exp, { familyId: 'probe' });
      await store.deleteAll({ familyId: 'probe' });
    }
    return Number(process.hrtime.bigint() - t) / 1e6;
  };
  const small = await time();
  for (let i = 0; i < 200_000; i++) {
    await store.add(`bulk${i}`, exp, { familyId: `f${i}` });
  }
  const large = await time();
  // A full scan would be ~1000x slower at 200k records; allow generous noise.
  assert.ok(large < small * 20 + 50, `small=${small}ms large=${large}ms`);
});

test('memory: default cap rejects new records instead of evicting old ones', async () => {
  const store = createMemoryRegistryStore(binding, { maxSize: 2, gc: { strategy: 'lazy' } });
  await store.add('a', future());
  await store.add('b', future());
  await assert.rejects(
    () => store.add('c', future()),
    err => err instanceof StoreError && err.code === CODE,
  );
  assert.equal(await store.has('a'), true);
  assert.equal(await store.has('b'), true);
  await store.add('a', future()); // overwriting an existing key is not growth
});

test('memory: a full store first sweeps expired records', async () => {
  const store = createMemoryRegistryStore(binding, { maxSize: 1, gc: { strategy: 'lazy' } });
  await store.add('gone', Math.floor(Date.now() / 1000) - 1);
  await store.add('new', future());
  assert.equal(await store.has('new'), true);
});

test('memory: the default cap is finite', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  assert.equal(store.maxSize, 1_000_000);
});

const fakeNodeRedis = () =>
  Object.assign(createFakeRedis({ dialect: 'node-redis', eval: () => null }), {
    scan: async () => ({ cursor: '0', keys: [] }),
  });

const redisBinding = { StoreError, storeErrorCode: CODE, defaultKeyPrefix: 'test:' };

test('redis: requires a client', () => {
  assert.throws(
    () => createRedisRegistryStore(redisBinding, /** @type {any} */ ({})),
    err => err instanceof StoreError && err.code === CODE,
  );
});

test('redis: add / has / get / delete via node-redis dialect', async () => {
  const client = fakeNodeRedis();
  const store = createRedisRegistryStore(redisBinding, { client, dialect: 'node-redis' });
  await store.add('a', future(), { fam: 'x' });
  assert.ok(client.kv.has('test:a'));
  assert.equal(await store.has('a'), true);
  assert.equal((await store.get('a')).metadata.fam, 'x');
  await store.delete('a');
  assert.equal(await store.has('a'), false);
});

test('redis: size() is unsupported', () => {
  const store = createRedisRegistryStore(redisBinding, { client: fakeNodeRedis(), dialect: 'node-redis' });
  assert.throws(
    () => store.size(),
    err => err instanceof StoreError && err.code === CODE,
  );
});

test('redis: a client missing a method the store uses is refused at construction', () => {
  for (const method of ['get', 'set', 'del', 'exists', 'scan', 'eval']) {
    const client = fakeNodeRedis();
    delete client[method];
    assert.throws(
      () => createRedisRegistryStore(redisBinding, { client }),
      err => err instanceof StoreError && err.code === CODE && err.message.includes(`'${method}()'`),
    );
  }
});

test('redis: the dialect override also applies to the family index write', async () => {
  // A wrapped ioredis client that auto-detection reads as node-redis.
  const calls = [];
  const client = createFakeRedis({ eval: () => 1 });
  delete client.status;
  client.scan = async () => ['0', []];
  client.eval = async (_script, ...rest) => {
    calls.push(rest);
    return 1;
  };
  const store = createRedisRegistryStore(redisBinding, { client, dialect: 'ioredis' });
  await store.add('a', future(), { familyId: 'x' });
  // ioredis form: numkeys, keys, args
  assert.deepEqual(calls[0].slice(0, 3), [2, 'test:a', 'test:~fam~x']);
});

const rotateChild = (key, familyId = 'f') => ({ key, expiresAt: future(), metadata: unused(familyId) });

test('memory: rotate stamps the parent and stores the successor, once', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('p', future(), unused('f'));
  const first = await store.rotate('p', 10, rotateChild('c1'), { successor: 'abc' });
  assert.equal(first.outcome, 'rotated');
  assert.equal((await store.get('p')).metadata.usedAt, 10);
  assert.equal((await store.get('p')).metadata.successor, 'abc');
  assert.equal(await store.has('c1'), true);
  assert.equal((await store.rotate('p', 11, rotateChild('c2'))).outcome, 'used');
  assert.equal(await store.has('c2'), false);
  assert.equal(await store.rotate('missing', 11, rotateChild('c3')), null);
  assert.equal(await store.deleteAll({ familyId: 'f' }), 2);
});

test('memory: rotate refuses a revoked family and changes nothing', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await store.add('p', future(), unused('f'));
  await store.add('rev:f', future(), { revokedAt: Date.now() });
  const result = await store.rotate('p', 10, rotateChild('c'), { revokedKey: 'rev:f', startedAt: Date.now() - 1000 });
  assert.equal(result.outcome, 'revoked');
  assert.equal(await store.has('c'), false);
  assert.equal((await store.get('p')).metadata.usedAt, null);
});

test('memory: a full store refuses the successor before the parent is spent', async () => {
  const store = createMemoryRegistryStore(binding, { maxSize: 1, gc: { strategy: 'lazy' } });
  await store.add('p', future(), unused('f'));
  await assert.rejects(() => store.rotate('p', 10, rotateChild('c')), { code: CODE });
  assert.equal((await store.get('p')).metadata.usedAt, null);
});

test('memory: rotate validates its arguments', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  await assert.rejects(() => store.rotate('p', 1, { key: '' }), { code: CODE });
  await assert.rejects(() => store.rotate('p', 1, rotateChild('c'), { successor: 'not base64url!' }), { code: CODE });
});

test('redis: deleteAll({ familyId }) for a family with no index does not scan the keyspace', async () => {
  let scans = 0;
  const client = Object.assign(createFakeRedis({ dialect: 'node-redis', eval: () => null }), {
    scan: async () => {
      scans++;
      return { cursor: '0', keys: [] };
    },
  });
  const store = createRedisRegistryStore(redisBinding, { client, dialect: 'node-redis' });
  assert.equal(await store.deleteAll({ familyId: 'gone' }), 0);
  assert.equal(scans, 0);

  const legacy = createRedisRegistryStore(redisBinding, { client, dialect: 'node-redis', scanLegacyFamilies: true });
  assert.equal(await legacy.deleteAll({ familyId: 'gone' }), 0);
  assert.equal(scans, 1);

  // Filters without a familyId have no index to use.
  await store.deleteAll({ userId: 'u1' });
  assert.equal(scans, 2);
});

test('redis: scanLegacyFamilies must be a boolean', () => {
  assert.throws(
    () => createRedisRegistryStore(redisBinding, { client: fakeNodeRedis(), scanLegacyFamilies: 'yes' }),
    err => err instanceof StoreError && err.code === CODE,
  );
});

test('redis: markUsed and rotate tag each call with a fresh attempt id', async () => {
  const seen = [];
  const client = createFakeRedis({
    eval: ({ args }) => {
      seen.push(args.at(-1));
      return null;
    },
  });
  client.scan = async () => ['0', []];
  const store = createRedisRegistryStore(redisBinding, { client });
  await store.markUsed('a', 1);
  await store.markUsed('a', 1);
  await store.rotate('a', 1, rotateChild('c'));
  assert.equal(seen.length, 3);
  assert.equal(new Set(seen).size, 3);
  for (const id of seen) {
    assert.match(id, /^[A-Za-z0-9_-]{22}$/);
  }
});

test('deleteAll refuses an empty filter or an undefined filter value (memory and Redis)', async () => {
  const stores = [
    createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } }),
    createRedisRegistryStore(redisBinding, { client: fakeNodeRedis(), dialect: 'node-redis' }),
  ];
  for (const store of stores) {
    await store.add('a', future(), { userId: 'u' });
    for (const filter of [{}, { userId: undefined }, { familyId: 'f', userId: undefined }]) {
      await assert.rejects(
        () => store.deleteAll(filter),
        err => err instanceof StoreError && err.code === CODE,
        JSON.stringify(filter),
      );
    }
    assert.equal(await store.has('a'), true);
  }
});

test('memory: lru without a cap uses the default cap', () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lru' } });
  assert.equal(store.maxSize, 1_000_000);
  store._stop();
});

test('memory: records do not alias the caller metadata', async () => {
  const store = createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } });
  const metadata = { userId: 'u1', list: [1] };
  await store.add('a', future(), metadata);
  metadata.userId = 'evil';
  metadata.list.push(2);
  assert.deepEqual((await store.get('a')).metadata, { userId: 'u1', list: [1] });

  const got = await store.get('a');
  got.metadata.userId = 'evil';
  got.metadata.list.push(2);
  assert.deepEqual((await store.get('a')).metadata, { userId: 'u1', list: [1] });

  const used = await store.markUsed('a', 5);
  used.record.metadata.usedAt = null;
  assert.equal((await store.markUsed('a', 6)).swapped, false);
  const again = await store.markUsed('a', 7);
  again.record.metadata.list.push(3);
  assert.deepEqual((await store.get('a')).metadata.list, [1]);

  await store.add('p', future(), unused('f'));
  const child = rotateChild('c');
  const rotated = await store.rotate('p', 8, child);
  child.metadata.payload = 'changed';
  rotated.record.metadata.usedAt = null;
  assert.equal((await store.get('p')).metadata.usedAt, 8);
  assert.notEqual((await store.get('c')).metadata.payload, 'changed');
});

test('memory and Redis registry stores share no object with their caller', async () => {
  const stores = [
    createMemoryRegistryStore(binding, { gc: { strategy: 'lazy' } }),
    createRedisRegistryStore(redisBinding, { client: fakeNodeRedis(), dialect: 'node-redis' }),
  ];
  for (const store of stores) {
    await assertStoreIsolation({
      put: data => store.add('k', future(), { data }),
      get: async () => (await store.get('k')).metadata.data,
    });
  }
});

// Count every client command a call sends, by method name.
function countingClient(client) {
  const calls = [];
  const proxy = new Proxy(client, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target);
      if (typeof value !== 'function' || typeof prop !== 'string') {
        return value;
      }
      return (...args) => {
        calls.push(prop.toLowerCase());
        return value.apply(target, args);
      };
    },
  });
  return { proxy, calls };
}

test('redis: add with a family is one script round trip', async () => {
  for (const dialect of ['ioredis', 'node-redis']) {
    const scripts = [];
    const fake = createFakeRedis({
      dialect,
      eval: ({ keys, args }) => {
        scripts.push({ keys, args });
        return 1;
      },
    });
    fake.scan = async () => (dialect === 'ioredis' ? ['0', []] : { cursor: '0', keys: [] });
    const { proxy, calls } = countingClient(fake);
    const store = createRedisRegistryStore(redisBinding, { client: proxy, dialect });
    await store.add('a', future(), { familyId: 'x' });
    assert.deepEqual(calls, ['eval'], dialect);
    assert.deepEqual(scripts[0].keys, ['test:a', 'test:~fam~x'], dialect);
    assert.equal(JSON.parse(scripts[0].args[0]).metadata.familyId, 'x', dialect);

    // Without a family there is nothing to index: one SET.
    calls.length = 0;
    await store.add('b', future(), { userId: 'u' });
    assert.deepEqual(calls, ['set'], dialect);
  }
});

test('redis: a cluster client keeps the separate index and record writes', async () => {
  const fake = createFakeRedis({ eval: () => 1 });
  fake.scan = async () => ['0', []];
  fake.nodes = () => [];
  const { proxy, calls } = countingClient(fake);
  const store = createRedisRegistryStore(redisBinding, { client: proxy, dialect: 'ioredis' });
  await store.add('a', future(), { familyId: 'x' });
  assert.deepEqual(calls, ['sadd', 'eval', 'set']);
  assert.ok(fake.kv.has('test:a'));
  assert.ok(fake.sets.get('test:~fam~x').has('test:a'));
});

test('redis: deleteAll prunes stale family index members with one SREM', async () => {
  for (const dialect of ['ioredis', 'node-redis']) {
    const fake = createFakeRedis({ dialect, eval: () => 1 });
    fake.scan = async () => (dialect === 'ioredis' ? ['0', []] : { cursor: '0', keys: [] });
    const srems = [];
    if (dialect === 'ioredis') {
      fake.srem = async (key, ...members) => (srems.push(members), members.length);
    } else {
      fake.sRem = async (key, members) => (srems.push([members].flat()), [members].flat().length);
    }
    fake.del = async (...keys) => keys.flat().filter(k => fake.kv.delete(k)).length;
    fake.sets.set('test:~fam~x', new Set(['test:gone1', 'test:gone2', 'test:live']));
    fake.kv.set('test:live', JSON.stringify({ expiresAt: future(), metadata: { familyId: 'x', kind: 'r' } }));
    const store = createRedisRegistryStore(redisBinding, { client: fake, dialect });
    assert.equal(await store.deleteAll({ familyId: 'x', kind: 'r' }), 1);
    assert.equal(srems.length, 1, dialect);
    assert.deepEqual(srems[0].sort(), ['test:gone1', 'test:gone2', 'test:live'], dialect);
  }
});
