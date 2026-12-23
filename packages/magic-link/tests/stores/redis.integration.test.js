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
import { createMagicLink, revokeAllForEmail, verifyMagicLink } from '../../src/index.js';

// Records the Redis commands a store sends, in either driver's spelling.
function counting(client) {
  const sent = [];
  const COMMANDS = new Set([
    'get',
    'set',
    'del',
    'eval',
    'mget',
    'sadd',
    'srem',
    'smembers',
    'scard',
    'pexpire',
    'pttl',
  ]);
  const proxy = new Proxy(client, {
    get(target, prop) {
      const value = target[prop];
      if (typeof prop === 'string' && typeof value === 'function' && COMMANDS.has(prop.toLowerCase())) {
        return (...args) => {
          sent.push(prop.toLowerCase());
          return value.apply(target, args);
        };
      }
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  return { client: proxy, sent };
}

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

forEachRedisDriver('magic-link redis store — round trips', ({ test, client, ns, raw, cluster }) => {
  const SECRET = 'thirty-two-byte-secret-for-magic-tests!';

  test('create, verify + consume and revoke send a fixed number of commands', async () => {
    const { client: proxied, sent } = counting(client());
    const store = redisStore(proxied, { keyPrefix: ns('rt') });
    const base = { secret: SECRET, baseUrl: 'https://app.example/v', expiresIn: '15m', store };

    const plain = await createMagicLink({ ...base, email: 'a@x.com', maxPendingPerEmail: Infinity });
    // A cluster keeps the record and its index in different slots: the
    // record, the index entry and the index expiry go out separately.
    assert.deepEqual(sent.splice(0).sort(), cluster ? ['eval', 'sadd', 'set'] : ['eval']);
    const res = await verifyMagicLink(plain.token, { secret: SECRET, store });
    assert.equal(res.valid, true);
    assert.equal(res.email, 'a@x.com');
    assert.deepEqual(sent.splice(0), ['eval']);
    assert.equal((await verifyMagicLink(plain.token, { secret: SECRET, store })).reason, 'consumed');
    sent.length = 0;

    const now = Date.now();
    for (let i = 0; i < 6; i++) {
      await createMagicLink({ ...base, email: 'b@x.com', now: now + i });
    }
    assert.equal((await store.listByEmail('b@x.com')).filter(r => !r.consumedAt).length, 5, 'default cap');
    sent.length = 0;
    assert.equal(await revokeAllForEmail('b@x.com', { store }), 5);
    // On a cluster: one single-key script per link (six, one already revoked).
    const evals = cluster ? Array(6).fill('eval') : ['eval'];
    assert.deepEqual(sent.splice(0).sort(), [...evals, 'smembers', 'smembers']);
  });

  test('put indexes the link and gives the index set a bounded TTL in one script', async () => {
    const keyPrefix = ns('p');
    const store = redisStore(client(), { keyPrefix });
    await store.put(newRecord('a', 'u@x.com'));
    assert.deepEqual(await raw.smembers(`${keyPrefix}e:mlink:u@x.com`), ['a']);
    const pttl = await raw.pttl(`${keyPrefix}a`);
    assert.ok(pttl > 0 && pttl <= 60_000, `record TTL ${pttl}`);
  });

  test('getAndConsume returns the stored record once as consumed by this call', async () => {
    const store = redisStore(client(), { keyPrefix: ns('g') });
    const metadata = { tags: [], nothing: null, nested: { list: [] } };
    await store.put(newRecord('id1', 'a@x.com', { metadata, consumedAt: null }));
    const first = await store.getAndConsume('id1');
    assert.equal(first.consumed, true);
    assert.deepEqual(first.record.metadata, metadata);
    assert.equal((await store.getAndConsume('id1')).consumed, false);
    assert.ok((await store.getById('id1')).consumedAt > 0);
    assert.equal(await store.getAndConsume('missing'), null);
  });

  test('revokeByEmail prunes gone and moved ids from both index sets', async () => {
    const keyPrefix = ns('v');
    const store = redisStore(client(), { keyPrefix });
    await store.put(newRecord('a', 'u@x.com'));
    await store.put(newRecord('moved', 'other@x.com'));
    await raw.sadd(`${keyPrefix}e:mlink:u@x.com`, 'ghost');
    await raw.sadd(`${keyPrefix}e:u@x.com`, 'moved');
    assert.equal(await store.revokeByEmail('u@x.com'), 1);
    assert.deepEqual(await raw.smembers(`${keyPrefix}e:mlink:u@x.com`), ['a']);
    assert.deepEqual(await raw.smembers(`${keyPrefix}e:u@x.com`), []);
    assert.equal((await store.getById('moved')).consumedAt, undefined);
  });
});
