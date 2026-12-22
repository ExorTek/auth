import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApiKeyError } from '../src/index.js';
import { redisStore } from '../src/stores/redis.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { get: down, set: down, del: down, sadd: down, srem: down, smembers: down, mget: down };

test('a driver failure is STORE_ERROR with the driver error as cause', async () => {
  const store = redisStore(client);
  for (const call of [() => store.getById('a'), () => store.listByUser('u'), () => store.revoke('a')]) {
    await assert.rejects(call(), err => {
      assert.ok(err instanceof ApiKeyError);
      assert.equal(err.code, 'STORE_ERROR');
      assert.equal(err.status, 500);
      assert.equal(err.cause, driverError);
      return true;
    });
  }
});

test('a bad client is INVALID_ARGUMENT', () => {
  assert.throws(() => redisStore({}), { code: 'INVALID_ARGUMENT' });
});
