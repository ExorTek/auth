/**
 * Integration test — runs against a real Redis when `REDIS_URL` is
 * set. Skipped otherwise so a fresh clone can `yarn test` without
 * Docker.
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://127.0.0.1:6379 yarn workspace @exortek/magic-link test
 *
 * Covers real-Redis-only behaviour the fake can't reach: the actual
 * CONSUME Lua script's atomicity, the real INCR + PEXPIRE contract,
 * cjson vs Node's JSON stringifier. Runs against both supported clients,
 * because `consume` and the rate counter are Lua calls and the two
 * drivers pass `eval` arguments differently.
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';
import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { redisStore } from '../../src/stores/redis.js';

function newRecord(id, email, extras = {}) {
  return {
    id,
    email,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    ...extras,
  };
}

forEachRedisDriver('magic-link redis store', ({ test, client, ns, raw }) => {
  test('put + getById + consume atomicity', async () => {
    const store = redisStore(client(), { keyPrefix: ns('a') });
    await store.put(newRecord('id1', 'a@x.com'));

    const back = await store.getById('id1');
    assert.equal(back.email, 'a@x.com');

    assert.equal(await store.consume('id1'), true, 'first consume must win');
    assert.equal(await store.consume('id1'), false, 'second consume must lose');

    const after = await store.getById('id1');
    assert.ok(after.consumedAt > 0);
  });

  test('a record stored with an explicit consumedAt: null is still consumable', async () => {
    const store = redisStore(client(), { keyPrefix: ns('b') });
    await store.put(newRecord('id-null', 'a@x.com', { consumedAt: null }));

    assert.equal(
      await store.consume('id-null'),
      true,
      'an unconsumed link must be consumable whether consumedAt is absent or explicitly null',
    );
  });

  test('incrRate increments and PEXPIRE binds a TTL', async () => {
    const keyPrefix = ns('c');
    const store = redisStore(client(), { keyPrefix });

    const a = await store.incrRate('u@x.com', 60_000);
    const b = await store.incrRate('u@x.com', 60_000);
    assert.equal(a.count, 1);
    assert.equal(b.count, 2);

    // Real Redis PTTL reports the remaining ms — must be > 0 and ≤ 60_000.
    const pttl = await raw.pttl(`${keyPrefix}rate:u@x.com`);
    assert.ok(pttl > 0 && pttl <= 60_000, `expected a bounded TTL, got ${pttl}`);
  });

  test('listByEmail returns every put and revokeByEmail flips consumedAt', async () => {
    const store = redisStore(client(), { keyPrefix: ns('d') });
    await store.put(newRecord('a', 'u@x.com'));
    await store.put(newRecord('b', 'u@x.com'));

    assert.equal((await store.listByEmail('u@x.com')).length, 2);
    assert.equal(await store.revokeByEmail('u@x.com'), 2);
  });

  test('the per-email index set expires with its links and is never shortened', async () => {
    const keyPrefix = ns('e');
    const store = redisStore(client(), { keyPrefix });
    await store.put(newRecord('a', 'u@x.com', { expiresAt: Date.now() + 60_000 }));
    const first = await raw.pttl(`${keyPrefix}e:mlink:u@x.com`);
    assert.ok(first > 0 && first <= 60_000, `expected a bounded index TTL, got ${first}`);

    await store.put(newRecord('b', 'u@x.com', { expiresAt: Date.now() + 5_000 }));
    const second = await raw.pttl(`${keyPrefix}e:mlink:u@x.com`);
    assert.ok(second > 5_000, `a shorter link must not shorten the index TTL, got ${second}`);
  });

  test('shares no object with its caller (same as memory)', async () => {
    const store = redisStore(client(), { keyPrefix: ns('contract') });
    await assertStoreIsolation({
      put: metadata => store.put({ id: 'id1', email: 'a@x.com', expiresAt: Date.now() + 60_000, metadata }),
      get: async () => (await store.getById('id1')).metadata,
    });
    await assertStoreIsolation({
      put: metadata => store.put({ id: 'id2', email: 'b@x.com', expiresAt: Date.now() + 60_000, metadata }),
      get: async () => (await store.listByEmail('b@x.com'))[0].metadata,
    });
  });
});

forEachRedisDriver('magic-link redis store — consume keeps the record intact', ({ test, client, ns, raw }) => {
  const metadata = { tags: [], nothing: null, big: 0.1234567890123456, nested: { list: [] } };

  test('consume does not rewrite the caller metadata', async () => {
    const prefix = ns('m');
    const store = redisStore(client(), { keyPrefix: prefix });
    await store.put(newRecord('id1', 'a@x.com', { metadata }));
    const before = await raw.pttl(`${prefix}id1`);

    assert.equal(await store.consume('id1'), true);

    const after = await store.getById('id1');
    assert.deepEqual(after.metadata, metadata);
    assert.ok(after.consumedAt > 0);
    const pttl = await raw.pttl(`${prefix}id1`);
    assert.ok(pttl > 0 && pttl <= before, `consume must keep the TTL; got ${pttl}`);
    assert.equal(await store.consume('id1'), false);
  });

  test('revokeByEmail does not rewrite the caller metadata', async () => {
    const store = redisStore(client(), { keyPrefix: ns('r') });
    await store.put(newRecord('id1', 'a@x.com', { metadata }));
    assert.equal(await store.revokeByEmail('a@x.com'), 1);
    assert.deepEqual((await store.getById('id1')).metadata, metadata);
  });

  test('a record consumed by the previous script still reads as consumed', async () => {
    const prefix = ns('o');
    const store = redisStore(client(), { keyPrefix: prefix });
    // The old script re-encoded the record, leaving consumedAt anywhere in it.
    const old = JSON.stringify({ ...newRecord('id1', 'a@x.com'), consumedAt: 1 });
    await raw.setWithTTL(`${prefix}id1`, old, 60_000);
    assert.equal(await store.consume('id1'), false);
  });
});
