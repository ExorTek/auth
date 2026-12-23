/**
 * Store adapters — memory backend + Redis mock clients (dialect
 * detection, basic ops, markUsed CAS). A live-Redis run lives in
 * stores/redis.integration.test.js.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  createEvalClients,
  createIoredisStringClient,
  createNodeRedisStringClient,
} from '@exortek/shared/test-helpers/redis-mocks';
import { createStore, createMemoryStore } from '../src/stores.js';
import { PasetoError, ErrorCode } from '../src/index.js';

const NOW = () => Math.floor(Date.now() / 1000);

// memory

test('memory: add/get/has/delete round-trip with expiry enforcement', async () => {
  const store = createMemoryStore();
  await store.add('k', NOW() + 60, { familyId: 'F1' });
  assert.equal(await store.has('k'), true);
  assert.equal((await store.get('k')).metadata.familyId, 'F1');
  await store.delete('k');
  assert.equal(await store.has('k'), false);
  store._stop();
});

test('memory: expired records are never returned', async () => {
  const store = createMemoryStore({ gc: { strategy: 'lazy' } });
  await store.add('k', NOW() - 1);
  assert.equal(await store.get('k'), null);
  store._stop();
});

test('memory: deleteAll removes a whole family', async () => {
  const store = createMemoryStore();
  await store.add('a', NOW() + 60, { familyId: 'F' });
  await store.add('b', NOW() + 60, { familyId: 'F' });
  await store.add('c', NOW() + 60, { familyId: 'G' });
  assert.equal(await store.deleteAll({ familyId: 'F' }), 2);
  assert.equal(await store.has('c'), true);
  store._stop();
});

test('memory: markUsed stamps usedAt once (CAS semantics)', async () => {
  const store = createMemoryStore();
  await store.add('r', NOW() + 60, { familyId: 'F', usedAt: null });
  const first = await store.markUsed('r', 1000);
  assert.equal(first.swapped, true);
  const second = await store.markUsed('r', 2000);
  assert.equal(second.swapped, false);
  assert.equal(second.record.metadata.usedAt, 1000);
  store._stop();
});

// redis — mock clients

test('redis: ioredis-style client uses positional PX', async () => {
  const { client, setCalls } = createIoredisStringClient();

  const store = createStore('redis', { client, keyPrefix: 'test:' });
  // A record without a family is a plain SET (a family record goes through
  // one script that also indexes it).
  await store.add('key1', NOW() + 60, { userId: 'u1' });
  assert.equal(setCalls[0].key, 'test:key1');
  assert.equal(setCalls[0].rest[0], 'PX');
  assert.equal((await store.get('key1')).metadata.userId, 'u1');
});

test('redis: node-redis-style client uses options-object PX', async () => {
  const { client, setCalls } = createNodeRedisStringClient();
  const store = createStore('redis', { client, keyPrefix: 'test:' });
  await store.add('k2', NOW() + 60);
  assert.equal(setCalls[0].opts.PX > 0, true);
});

test('redis: markUsed dispatches the right EVAL form per dialect', async () => {
  const { ioredis, nodeRedis } = createEvalClients({
    ioredis: arg => [1, JSON.stringify({ usedAt: Number(arg), expiresAt: 1 })],
    nodeRedis: () => [0, JSON.stringify({ usedAt: 7, expiresAt: 1 })],
  });

  // ioredis — positional args
  const ioStore = createStore('redis', { client: ioredis, keyPrefix: 't:' });
  const ioRes = await ioStore.markUsed('k', 42);
  assert.deepEqual(ioredis.call, { numkeys: 1, key: 't:k', arg: '42' });
  assert.equal(ioRes.swapped, true);

  // node-redis — options object { keys, arguments }
  const nrStore = createStore('redis', { client: nodeRedis, keyPrefix: 't:' });
  const nrRes = await nrStore.markUsed('k', 42);
  assert.deepEqual(nodeRedis.call.keys, ['t:k']);
  // usedAt, then the attempt id that lets a resent call recognise its own stamp.
  assert.equal(nodeRedis.call.arguments[0], '42');
  assert.match(nodeRedis.call.arguments[1], /^[A-Za-z0-9_-]{22}$/);
  assert.equal(nrRes.swapped, false);
  assert.equal(nrRes.record.metadata.usedAt, 7);
});

test('redis: missing client raises STORE_ERROR', () => {
  assert.throws(
    () => createStore('redis', /** @type {any} */ ({})),
    err => err instanceof PasetoError && err.code === ErrorCode.STORE_ERROR,
  );
});

test('createStore: custom requires an impl object; unknown kind rejected', () => {
  const impl = { add() {}, get() {}, delete() {}, deleteAll() {}, has() {} };
  assert.equal(createStore('custom', { impl }), impl);
  assert.throws(
    () => createStore('custom', {}),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
  // A partial impl (missing has/get/delete/deleteAll) is rejected up front.
  assert.throws(
    () => createStore('custom', /** @type {any} */ ({ impl: { add() {} } })),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
  assert.throws(
    () => createStore('nope'),
    err => err.code === ErrorCode.INVALID_ARGUMENT,
  );
});
