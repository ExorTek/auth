import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRedisRefreshStore, createRedisReplayStore } from '../src/server/index.js';
import { OAuth2Error } from '../src/internal/errors.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { eval: down, get: down, set: down, del: down, sadd: down, srem: down, smembers: down, mget: down };

function isStoreError(err) {
  assert.ok(err instanceof OAuth2Error);
  assert.equal(err.code, 'STORE_ERROR');
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

test('replay store: an EVAL failure is STORE_ERROR', async () => {
  await assert.rejects(createRedisReplayStore(client).incr('k', 1000), isStoreError);
});

test('refresh store: a driver failure is STORE_ERROR', async () => {
  await assert.rejects(createRedisRefreshStore(client).get('t'), isStoreError);
  await assert.rejects(createRedisRefreshStore(client).rotate('t', { token: 'n' }), isStoreError);
});

test('a bad client is INVALID_ARGUMENT', () => {
  assert.throws(() => createRedisReplayStore({}), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => createRedisRefreshStore({}), { code: 'INVALID_ARGUMENT' });
});
