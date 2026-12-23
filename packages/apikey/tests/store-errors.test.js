import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ApiKeyError, ErrorCode, createApiKey } from '../src/index.js';
import { redisStore } from '../src/stores/redis.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { isOpen: true, get: down, set: down, del: down, sadd: down, srem: down, smembers: down, mget: down };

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

test('a full memory store surfaces as STORE_FULL (503) from createApiKey', async () => {
  const { memoryStore } = await import('../src/stores/memory.js');
  const store = memoryStore({ maxKeys: 1 });
  await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });
  await assert.rejects(createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store }), err => {
    assert.ok(err instanceof ApiKeyError);
    assert.equal(err.code, ErrorCode.STORE_FULL);
    assert.equal(err.status, 503);
    return true;
  });
});
