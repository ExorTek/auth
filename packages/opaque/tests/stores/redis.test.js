import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { OpaqueError, ErrorCode } from '../../src/index.js';

test('rejects a client that lacks get/set/del', () => {
  assert.throws(
    () => redisStore({}),
    err => err instanceof OpaqueError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('set + get round-trip (no TTL)', async () => {
  const store = redisStore(createFakeRedis());
  await store.set('hash1', { userId: 'usr_1' });
  assert.deepEqual(await store.get('hash1'), { userId: 'usr_1' });
});

test('set + get round-trip with expiresIn', async () => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.set('hash1', { a: 1 }, { expiresIn: '1h' });
  assert.ok(client.expiry.get('opaque:hash1') > Date.now());
});

test('get returns null for an unknown key', async () => {
  const store = redisStore(createFakeRedis());
  assert.equal(await store.get('nope'), null);
});

test('delete returns true/false based on whether the key existed', async () => {
  const store = redisStore(createFakeRedis());
  await store.set('hash1', { a: 1 });
  assert.equal(await store.delete('hash1'), true);
  assert.equal(await store.delete('hash1'), false);
});

test('keyPrefix option is prepended before every call', async () => {
  const client = createFakeRedis();
  const store = redisStore(client, { keyPrefix: 'myapp:opaque:' });
  await store.set('hash1', { a: 1 });
  assert.ok(client.kv.has('myapp:opaque:hash1'));
});

test('falls back to object-options set() (node-redis v4 shape)', async () => {
  const store = redisStore(createFakeRedis({ dialect: 'node-redis' }));
  await store.set('hash1', { a: 1 }, { expiresIn: '1h' });
  assert.deepEqual(await store.get('hash1'), { a: 1 });
});
