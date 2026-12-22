import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createIoredisStringClient, createNodeRedisStringClient } from '@exortek/shared/test-helpers/redis-mocks';
import { createStore, createMemoryStore, createRedisStore } from '../src/stores.js';
import { JwtError, ErrorCode } from '../src/index.js';

const NOW = () => Math.floor(Date.now() / 1000);

// memory store — basic ops
test('memory: add / has / get / delete roundtrip', async () => {
  const store = createStore('memory');
  await store.add('a', NOW() + 60, { userId: 'u1' });
  assert.equal(await store.has('a'), true);
  const record = await store.get('a');
  assert.ok(record);
  assert.equal(record.metadata.userId, 'u1');
  await store.delete('a');
  assert.equal(await store.has('a'), false);
  store._stop();
});

test('memory: expired entry returns false under lazy strategy', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  await store.add('a', NOW() - 1); // already expired
  assert.equal(await store.has('a'), false);
  assert.equal(await store.get('a'), null);
  store._stop();
});

test('memory: expired entry returns false under interval strategy (before next sweep)', async () => {
  const store = createStore('memory', { gc: { strategy: 'interval', interval: '1h' } });
  await store.add('a', NOW() - 1);
  assert.equal(await store.has('a'), false);
  assert.equal(await store.get('a'), null);
  store._stop();
});

test('memory: expired entry returns false under lru strategy (before next sweep)', async () => {
  const store = createStore('memory', { gc: { strategy: 'lru', interval: '1h', maxSize: 100 } });
  await store.add('a', NOW() - 1);
  assert.equal(await store.has('a'), false);
  assert.equal(await store.get('a'), null);
  store._stop();
});

test('memory: deleteAll matches on metadata filter', async () => {
  const store = createStore('memory');
  await store.add('r1', NOW() + 60, { family: 'F1', userId: 'u1' });
  await store.add('r2', NOW() + 60, { family: 'F1', userId: 'u1' });
  await store.add('r3', NOW() + 60, { family: 'F2', userId: 'u2' });
  const count = await store.deleteAll({ family: 'F1' });
  assert.equal(count, 2);
  assert.equal(await store.has('r1'), false);
  assert.equal(await store.has('r2'), false);
  assert.equal(await store.has('r3'), true);
  store._stop();
});

test('memory: LRU eviction caps size', async () => {
  const store = createStore('memory', { gc: { strategy: 'lru', maxSize: 2 } });
  // Refresh records that were never rotated are the only evictable entries.
  const unused = familyId => ({ familyId, payload: {}, usedAt: null });
  await store.add('a', NOW() + 60, unused('F1'));
  await store.add('b', NOW() + 60, unused('F2'));
  await store.add('c', NOW() + 60, unused('F3'));
  // 'a' should have been evicted (oldest insertion).
  assert.equal(await store.has('a'), false);
  assert.equal(await store.has('b'), true);
  assert.equal(await store.has('c'), true);
  store._stop();
});

test('memory: a revoked token stays revoked under capacity pressure', async () => {
  const store = createStore('memory', { gc: { strategy: 'lru', maxSize: 2 } });
  await store.add('revoked-jti', NOW() + 60);
  await store.add('other-jti', NOW() + 60);
  await assert.rejects(
    () => store.add('third-jti', NOW() + 60),
    err => err instanceof JwtError && err.code === ErrorCode.STORE_ERROR,
  );
  assert.equal(await store.has('revoked-jti'), true);
  store._stop();
});

test('memory: invalid inputs raise STORE_ERROR', async () => {
  const store = createStore('memory');
  await assert.rejects(
    () => store.add('', NOW() + 60),
    err => err instanceof JwtError && err.code === ErrorCode.STORE_ERROR,
  );
  await assert.rejects(
    () => store.add('a', NaN),
    err => err instanceof JwtError && err.code === ErrorCode.STORE_ERROR,
  );
  store._stop();
});

// custom store — user-supplied impl
test("custom: caller's implementation is used verbatim", async () => {
  const map = new Map();
  const impl = {
    async add(key, expiresAt, metadata) {
      map.set(key, { expiresAt, metadata });
    },
    async has(key) {
      return map.has(key);
    },
    async get(key) {
      return map.get(key) || null;
    },
    async delete(key) {
      map.delete(key);
    },
    async deleteAll() {
      const n = map.size;
      map.clear();
      return n;
    },
    size() {
      return map.size;
    },
    _stop() {},
  };
  const store = createStore('custom', { impl });
  await store.add('a', NOW() + 60, { any: 'meta' });
  assert.equal(await store.has('a'), true);
  assert.equal((await store.get('a')).metadata.any, 'meta');
  await store.delete('a');
  assert.equal(await store.has('a'), false);
});

test('custom: missing impl raises INVALID_ARGUMENT', () => {
  assert.throws(
    () => createStore('custom', /** @type {any} */ ({})),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('custom: impl missing a required method raises INVALID_ARGUMENT', () => {
  // Only `add` — the store contract needs has/get/delete/deleteAll too.
  assert.throws(
    () => createStore('custom', /** @type {any} */ ({ impl: { add() {} } })),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('createStore: unknown kind raises INVALID_ARGUMENT', () => {
  assert.throws(
    () => createStore(/** @type {any} */ ('mongodb'), {}),
    err => err instanceof JwtError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

// redis store — mock client (dialect detection + basic ops)
test('redis: ioredis-style client — positional EX', async () => {
  const { client, setCalls } = createIoredisStringClient();

  const store = createStore('redis', { client, keyPrefix: 'test:' });
  await store.add('key1', NOW() + 60, { family: 'F1' });
  assert.equal(setCalls[0].key, 'test:key1');
  assert.equal(setCalls[0].rest[0], 'EX'); // ioredis positional
  const record = await store.get('key1');
  assert.ok(record);
  assert.equal(record.metadata.family, 'F1');
});

test('redis: node-redis-style client — options object EX', async () => {
  const { client, setCalls } = createNodeRedisStringClient();

  const store = createStore('redis', { client, keyPrefix: 'test:' });
  await store.add('k2', NOW() + 60);
  assert.equal(setCalls[0].opts.EX > 0, true);
});

test('redis: missing client raises STORE_ERROR', () => {
  assert.throws(
    () => createStore('redis', /** @type {any} */ ({})),
    err => err instanceof JwtError && err.code === ErrorCode.STORE_ERROR,
  );
});

// markUsed — memory store
test('memory: markUsed stamps usedAt atomically on first call', async () => {
  const store = createStore('memory');
  await store.add('r1', NOW() + 60, { familyId: 'F1', usedAt: null });
  const result = await store.markUsed('r1', 1000);
  assert.ok(result);
  assert.equal(result.swapped, true);
  assert.equal(result.record.metadata.usedAt, 1000);
  store._stop();
});

test('memory: markUsed returns swapped:false when already used', async () => {
  const store = createStore('memory');
  await store.add('r1', NOW() + 60, { familyId: 'F1', usedAt: 500 });
  const result = await store.markUsed('r1', 1000);
  assert.ok(result);
  assert.equal(result.swapped, false);
  assert.equal(result.record.metadata.usedAt, 500);
  store._stop();
});

test('memory: markUsed returns null for missing key', async () => {
  const store = createStore('memory');
  const result = await store.markUsed('missing', 1000);
  assert.equal(result, null);
  store._stop();
});

test('memory: markUsed returns null for expired key', async () => {
  const store = createStore('memory', { gc: { strategy: 'lazy' } });
  await store.add('r1', NOW() - 1, { usedAt: null });
  const result = await store.markUsed('r1', 1000);
  assert.equal(result, null);
  store._stop();
});

test('memory: markUsed with no prior metadata still works', async () => {
  const store = createStore('memory');
  await store.add('r1', NOW() + 60);
  const result = await store.markUsed('r1', 1000);
  assert.ok(result);
  assert.equal(result.swapped, true);
  assert.equal(result.record.metadata.usedAt, 1000);
  store._stop();
});

// direct factory exports (stores subpath)
test('createMemoryStore: exported from stores, add / has / get', async () => {
  const store = createMemoryStore();
  await store.add('m1', NOW() + 60, { userId: 'u1' });
  assert.equal(await store.has('m1'), true);
  assert.equal((await store.get('m1')).metadata.userId, 'u1');
  store._stop();
});

test('createRedisStore: exported from stores, accepts explicit dialect', async () => {
  const { client, setCalls } = createNodeRedisStringClient();
  const store = createRedisStore({ client, keyPrefix: 'd:', dialect: 'node-redis' });
  await store.add('k', NOW() + 60);
  assert.equal(setCalls[0].key, 'd:k');
  assert.equal(setCalls[0].opts.EX > 0, true);
  assert.equal(await store.has('k'), true);
});
