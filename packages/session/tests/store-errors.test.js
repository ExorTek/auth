import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redisStore } from '../src/stores/redis.js';
import { SessionError, ErrorCode } from '../src/errors.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { isOpen: true, get: down, set: down, del: down, sadd: down, srem: down, smembers: down, mget: down };

function isStoreError(err) {
  assert.ok(err instanceof SessionError);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

const record = { sid: 's', uid: 'u', expiresAt: Date.now() + 60_000 };
const found = async () => [JSON.stringify(record), null];

test('redis store: a driver failure is STORE_ERROR', async () => {
  const store = redisStore(client);
  await assert.rejects(store.get('s'), isStoreError);
  await assert.rejects(store.put(record), isStoreError);
  await assert.rejects(store.update('s', {}), isStoreError);
  await assert.rejects(store.revoke('s'), isStoreError);
  await assert.rejects(store.consume('s'), isStoreError);
  await assert.rejects(store.revokeAllForUser('u'), isStoreError);
  await assert.rejects(store.revokeAllExcept('u', 'k'), isStoreError);
  await assert.rejects(store.listByUser('u'), isStoreError);
  await assert.rejects(store.countActive('u'), isStoreError);
});

test('redis store: a failing write after a successful read is STORE_ERROR', async () => {
  const store = redisStore({ ...client, mget: found });
  await assert.rejects(store.update('s', {}), isStoreError);
  await assert.rejects(store.update('s', { uid: 'other' }), isStoreError);
  await assert.rejects(store.revoke('s'), isStoreError);
  await assert.rejects(store.consume('s'), isStoreError);
});

test('redis store: index add and prune failures are STORE_ERROR', async () => {
  const ok = async () => 'OK';
  await assert.rejects(redisStore({ ...client, set: ok }).put(record), isStoreError);

  const gone = async () => [null, null];
  await assert.rejects(
    redisStore({ ...client, smembers: async () => ['s'], mget: gone }).listByUser('u'),
    isStoreError,
  );
});
