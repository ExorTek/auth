import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRedisRegistryStore } from '../src/registry-store.js';

class StoreError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const CODE = 'STORE_ERROR';
const binding = { StoreError, storeErrorCode: CODE, defaultKeyPrefix: 'test:' };
const nothing = async () => null;

test('redis: a client of neither driver is refused at construction', () => {
  // The calling convention of `@upstash/redis`: lower-case SET options, which
  // the node-redis form would hand over unread.
  const client = { get: nothing, set: nothing, del: nothing, exists: nothing, scan: nothing, eval: nothing };
  assert.throws(
    () => createRedisRegistryStore(binding, { client }),
    err => err instanceof StoreError && err.code === CODE && /neither ioredis nor node-redis/.test(err.message),
  );
  // A wrapped client can still name its driver.
  assert.doesNotThrow(() => createRedisRegistryStore(binding, { client, dialect: 'node-redis' }));
});
