import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redisStore } from '../src/stores/redis.js';
import { OpaqueError, ErrorCode } from '../src/errors.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};

function isStoreError(err) {
  assert.ok(err instanceof OpaqueError);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

test('redis store: a driver failure is STORE_ERROR', async () => {
  const store = redisStore({ isOpen: true, get: down, set: down, del: down });
  await assert.rejects(store.set('k', {}), isStoreError);
  await assert.rejects(store.set('k', {}, { expiresIn: '1m' }), isStoreError);
  await assert.rejects(store.get('k'), isStoreError);
  await assert.rejects(store.delete('k'), isStoreError);
});
