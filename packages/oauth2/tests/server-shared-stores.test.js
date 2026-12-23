/**
 * Multi-node store wiring: a server that shares codes or refresh tokens
 * through an injected store must share the access-token deny-list too, or
 * a revocation only reaches the node that handled it.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';

import { buildServer } from './helpers/server.js';
import { createAuthCodeStore, createRefreshStore, createRevocationStore } from '../src/server/stores.js';
import { createRedisAttemptStore } from '../src/server/index.js';

test('a shared authCode or refresh store without stores.revocation is refused', () => {
  for (const stores of [{ authCode: createAuthCodeStore() }, { refresh: createRefreshStore() }]) {
    assert.throws(
      () => buildServer({ stores }),
      err => err.code === 'INVALID_ARGUMENT' && /stores\.revocation/.test(err.message),
    );
  }
  assert.ok(buildServer({ stores: { refresh: createRefreshStore(), revocation: createRevocationStore() } }).server);
  assert.ok(buildServer({ stores: { par: undefined } }).server);
});

test('createRedisAttemptStore counts within a window and peeks', async () => {
  const client = createFakeRedis({
    // INCR with a PX on the first hit, as the store's script does.
    eval: ({ keys, args }) => {
      const count = Number(client.kv.get(keys[0]) ?? 0) + 1;
      client.kv.set(keys[0], String(count));
      return [count, Number(args[0])];
    },
  });
  const store = createRedisAttemptStore(client, { keyPrefix: 't:' });
  assert.equal(await store.peek('k'), 0);
  assert.equal(await store.incr('k', 60_000), 1);
  assert.equal(await store.incr('k', 60_000), 2);
  assert.equal(await store.peek('k'), 2);
});
