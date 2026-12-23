/**
 * Live-Redis integration for the registry store's SCAN path with the client
 * options that change how keys are named. Skipped unless REDIS_URL is set.
 *
 *   REDIS_URL=redis://localhost:6379 node --test \
 *     packages/shared/tests/registry-store.redis-client.integration.test.js
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '../test-helpers/redis-drivers.js';
import { createRedisRegistryStore } from '../src/registry-store.js';

class StoreError extends Error {
  constructor(code, message, extra) {
    super(message, extra);
    this.code = code;
  }
}
const binding = { StoreError, storeErrorCode: 'STORE_ERROR', defaultKeyPrefix: 'reg:' };
const future = () => Math.floor(Date.now() / 1000) + 600;

forEachRedisDriver('registry store SCAN path', ({ test, client, ns, raw, driver }) => {
  // ioredis prefixes every key argument with `keyPrefix`, but not a SCAN
  // MATCH pattern, and SCAN returns the keys with the prefix on.
  test('deleteAll by metadata works through an ioredis client with a keyPrefix', async t => {
    if (driver !== 'ioredis') {
      return t.skip('keyPrefix is an ioredis option');
    }
    const base = client();
    const clientPrefix = ns('kp');
    const prefixed = base.isCluster
      ? base.duplicate([], { keyPrefix: clientPrefix })
      : base.duplicate({ keyPrefix: clientPrefix });
    try {
      const store = createRedisRegistryStore(binding, { client: prefixed, keyPrefix: 'bl:' });
      for (let i = 0; i < 30; i++) {
        await store.add(`t${i}`, future(), { userId: i % 3 === 0 ? 'u' : 'v' });
      }
      assert.equal(await store.deleteAll({ userId: 'u' }), 10);
      assert.equal(Number(await raw.exists(`${clientPrefix}bl:t0`)), 0);
      assert.equal(Number(await raw.exists(`${clientPrefix}bl:t1`)), 1);
    } finally {
      await prefixed.quit();
    }
  });

  test('deleteAll by metadata deletes across the whole keyspace', async () => {
    const store = createRedisRegistryStore(binding, { client: client(), keyPrefix: ns('all') });
    for (let i = 0; i < 60; i++) {
      await store.add(`t${i}`, future(), { userId: 'u' });
    }
    assert.equal(await store.deleteAll({ userId: 'u' }), 60);
    for (let i = 0; i < 60; i++) {
      assert.equal(await store.has(`t${i}`), false);
    }
  });
});
