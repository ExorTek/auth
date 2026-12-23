import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rateLimit } from '../src/rate-limit/index.js';
import { SecurityError, ErrorCode } from '../src/internal/errors.js';

const driverError = new Error('connection reset');
const down = async () => {
  throw driverError;
};
const client = { isOpen: true, eval: down, get: down, set: down, del: down };

function isStoreError(err) {
  assert.ok(err instanceof SecurityError);
  assert.equal(err.code, ErrorCode.STORE_ERROR);
  assert.equal(err.status, 500);
  assert.equal(err.cause, driverError);
  return true;
}

async function assertEveryMethodRejects(store) {
  await assert.rejects(store.get('k'), isStoreError);
  await assert.rejects(store.read('k'), isStoreError);
  await assert.rejects(store.incr('k', 1000), isStoreError);
  await assert.rejects(store.set('k', 1, 1000), isStoreError);
  await assert.rejects(store.decr('k'), isStoreError);
  await assert.rejects(store.compareAndSet('k', null, 'v', 1000), isStoreError);
  await assert.rejects(store.delete('k'), isStoreError);
  await assert.rejects(store.reset('k'), isStoreError);
}

test('redis store: a driver failure is STORE_ERROR', async () => {
  await assertEveryMethodRejects(rateLimit.stores.redis(client));
});

test('redis store: a failing defineCommand script is STORE_ERROR', async () => {
  const scripted = {
    ...client,
    defineCommand() {},
    exortekRlIncr: down,
    exortekRlRead: down,
    exortekRlDecr: down,
    exortekRlCas: down,
  };
  await assertEveryMethodRejects(rateLimit.stores.redis(scripted));
});

test('a limiter passes the store error through', async () => {
  const store = rateLimit.stores.redis(client);
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  await assert.rejects(limiter.check({ key: 'k' }), isStoreError);
});

test('memory store: bad options are INVALID_ARGUMENT', () => {
  for (const options of [{ maxKeys: 0 }, { maxKeys: 1.5 }, { sweepMs: 100 }]) {
    assert.throws(
      () => rateLimit.stores.memory(options),
      err => err instanceof SecurityError && err.code === ErrorCode.INVALID_ARGUMENT,
    );
  }
});

test('redis store: an incr reply that is not [count >= 1, ttl] is STORE_ERROR, never "under the limit"', async () => {
  for (const reply of [null, 3, '1', ['x', 'y'], [0, 5], [-1, 5], [1.5, 5], []]) {
    const ok = async () => 'OK';
    const store = rateLimit.stores.redis({ isOpen: true, eval: async () => reply, set: ok, del: ok });
    await assert.rejects(store.incr('k', 1000), err => {
      assert.ok(err instanceof SecurityError, `reply ${JSON.stringify(reply)}`);
      assert.equal(err.code, ErrorCode.STORE_ERROR);
      return true;
    });
    const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
    await assert.rejects(limiter.check({ key: 'k' }), { code: ErrorCode.STORE_ERROR });
  }
});

test('redis store: a reply with numbers as strings still parses', async () => {
  const ok = async () => 'OK';
  const store = rateLimit.stores.redis({ isOpen: true, eval: async () => ['3', '4500'], set: ok, del: ok });
  const { count } = await store.incr('k', 5000);
  assert.equal(count, 3);
});
