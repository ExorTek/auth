import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { MagicLinkError, ErrorCode } from '../../src/index.js';

/**
 * The shared fake plus enough of `eval` to run the CONSUME_SCRIPT and
 * INCR_RATE_SCRIPT semantics. The real scripts run in the integration suite.
 */
function fakeClient() {
  return createFakeRedis({
    eval({ script, keys: [key], args, client }) {
      // CONSUME_SCRIPT — flips consumedAt in-place.
      if (script.includes('"consumedAt":')) {
        const raw = client.kv.get(key);
        if (!raw || JSON.parse(raw).consumedAt) {
          return 0;
        }
        client.kv.set(key, `${raw.slice(0, -1)},"consumedAt":${Number(args[0])}}`);
        return 1;
      }
      // INCR_RATE_SCRIPT — INCR + PEXPIRE on first hit.
      if (script.includes("redis.call('INCR', key)")) {
        const ttlMs = Number(args[0]);
        const now = Date.now();
        const existing = client.kv.get(key);
        if (existing === undefined || (client.expiry.get(key) ?? 0) <= now) {
          client.kv.set(key, '1');
          client.expiry.set(key, now + ttlMs);
          return [1, ttlMs];
        }
        const next = Number(existing) + 1;
        client.kv.set(key, String(next));
        return [next, (client.expiry.get(key) ?? now + ttlMs) - now];
      }
      return null;
    },
  });
}

function newRecord(id, email) {
  return {
    id,
    email,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  };
}

test('rejects a client that lacks the required methods', () => {
  assert.throws(
    () => redisStore({}),
    err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('put + getById against a fake ioredis client', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('id1', 'a@x.com'));
  const back = await store.getById('id1');
  assert.equal(back.id, 'id1');
  assert.equal(back.email, 'a@x.com');
});

test('consume: atomic — second call returns false', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('id1', 'a@x.com'));
  assert.equal(await store.consume('id1'), true);
  assert.equal(await store.consume('id1'), false);
});

test('listByEmail: prunes dead index references', async () => {
  const client = fakeClient();
  const store = redisStore(client);
  await store.put(newRecord('alive', 'u@x.com'));
  await client.sadd('mlink:e:u@x.com', 'ghost');
  const rows = await store.listByEmail('u@x.com');
  const ids = rows.map(r => r.id);
  assert.deepEqual(ids, ['alive']);
});

test('revokeByEmail: returns count of newly-consumed records', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('a', 'u@x.com'));
  await store.put(newRecord('b', 'u@x.com'));
  await store.consume('a'); // already used
  const n = await store.revokeByEmail('u@x.com');
  assert.equal(n, 1);
});

test('incrRate: first call count=1, second count=2', async () => {
  const store = redisStore(fakeClient());
  const a = await store.incrRate('u@x.com', 60_000);
  const b = await store.incrRate('u@x.com', 60_000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
});

test('keyPrefix override: prepended everywhere', async () => {
  const client = fakeClient();
  const store = redisStore(client, { keyPrefix: 'myapp:mlink:' });
  await store.put(newRecord('id1', 'a@x.com'));
  assert.ok(client.kv.has('myapp:mlink:id1'));
  assert.ok(client.sets.has('myapp:mlink:e:mlink:a@x.com'));
});

test('redisStore: revokeByEmail works when destructured from the store', async () => {
  const store = redisStore(fakeClient());
  await store.put({ id: 'a', email: 'x@example.com', expiresAt: Date.now() + 60_000 });
  const { revokeByEmail } = store;
  assert.equal(await revokeByEmail('x@example.com'), 1);
});
