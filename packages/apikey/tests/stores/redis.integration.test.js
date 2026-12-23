/**
 * Integration test — runs against a real Redis when `REDIS_URL` is
 * set, against both supported clients. Skipped otherwise so a fresh
 * clone can `yarn test` without Docker.
 *
 * Local run:
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://127.0.0.1:6379 yarn workspace @exortek/apikey test
 *
 * Covers the client-boundary code the fake-client suite can't touch:
 * the real argument-splat on set commands, actual JSON round-trip, real
 * EXISTS semantics — all of which the two drivers spell differently.
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';
import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { createApiKey, verifyApiKey } from '../../src/index.js';
import { redisStore } from '../../src/stores/redis.js';

function newRecord(id, userId, extras = {}) {
  return {
    id,
    hash: 'x'.repeat(43),
    prefix: 'sk_live',
    userId,
    scopes: ['read'],
    createdAt: Date.now(),
    ...extras,
  };
}

forEachRedisDriver('apikey redis store', ({ test, client, ns }) => {
  test('put + getById round-trip', async () => {
    const store = redisStore(client(), { keyPrefix: ns('a') });
    await store.put(newRecord('id1', 'u1'));

    const back = await store.getById('id1');
    assert.equal(back.id, 'id1');
    assert.equal(back.userId, 'u1');
    assert.equal(back.prefix, 'sk_live');
  });

  test('revoke round-trip', async () => {
    const store = redisStore(client(), { keyPrefix: ns('b') });
    await store.put(newRecord('id1', 'u1'));

    assert.equal(await store.revoke('id1', 'why'), true);
    const back = await store.getById('id1');
    assert.ok(back.revokedAt > 0);
    assert.equal(back.revokedReason, 'why');

    assert.equal(await store.revoke('id1'), false, 'a second revoke must be a no-op');
  });

  test('concurrent revokes: exactly one caller is told it revoked the key', async () => {
    const store = redisStore(client(), { keyPrefix: ns('rc') });
    await store.put(newRecord('id1', 'u1'));
    const results = await Promise.all(Array.from({ length: 10 }, () => store.revoke('id1', 'race')));
    assert.equal(results.filter(Boolean).length, 1);
    assert.ok((await store.getById('id1')).revokedAt > 0);
  });

  test('concurrent revokeAllForUser: each key is counted once', async () => {
    const store = redisStore(client(), { keyPrefix: ns('rd') });
    await store.put(newRecord('a', 'u1'));
    await store.put(newRecord('b', 'u1'));
    const counts = await Promise.all(Array.from({ length: 5 }, () => store.revokeAllForUser('u1')));
    assert.equal(
      counts.reduce((sum, n) => sum + n, 0),
      2,
    );
  });

  test('revokeAllForUser + listByUser', async () => {
    const store = redisStore(client(), { keyPrefix: ns('c') });
    await store.put(newRecord('a', 'u'));
    await store.put(newRecord('b', 'u'));
    await store.put(newRecord('c', 'u2'));

    assert.equal((await store.listByUser('u')).length, 2);
    assert.equal(await store.revokeAllForUser('u'), 2);
    assert.equal((await store.listByUser('u2')).length, 1, 'another user must be untouched');
  });

  test('update userId reshuffles the reverse index', async () => {
    const store = redisStore(client(), { keyPrefix: ns('d') });
    await store.put(newRecord('id1', 'u1'));
    await store.update('id1', { userId: 'u2' });

    assert.deepEqual(await store.listByUser('u1'), []);
    const rows = await store.listByUser('u2');
    assert.equal(rows.length, 1);
    assert.equal(rows[0].id, 'id1');
  });

  test('shares no object with its caller (same as memory)', async () => {
    const store = redisStore(client(), { keyPrefix: ns('contract') });
    await assertStoreIsolation({
      put: metadata => store.put({ id: 'k1', userId: 'u1', metadata }),
      get: async () => (await store.getById('k1')).metadata,
    });
    await assertStoreIsolation({
      put: metadata => store.put({ id: 'k2', userId: 'u2', metadata }),
      get: async () => (await store.listByUser('u2'))[0].metadata,
    });
  });
});

// Delay every write (SET, or a script) the wrapped client sends until
// `release()`.
function holdingSets(real) {
  let release;
  const gate = new Promise(resolve => (release = resolve));
  let reached;
  const arrived = new Promise(resolve => (reached = resolve));
  const proxy = new Proxy(real, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (prop === 'set' || prop === 'eval') {
        return async (...args) => {
          reached();
          await gate;
          return value.apply(target, args);
        };
      }
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  return { proxy, arrived, release };
}

forEachRedisDriver('apikey lastUsedAt over redis', ({ test, client, ns }) => {
  test('a lastUsedAt write in flight does not undo a concurrent scope change', async () => {
    const prefix = ns('lu-scope');
    const admin = redisStore(client(), { keyPrefix: prefix });
    const { key, id } = await createApiKey({
      prefix: 'sk_live',
      userId: 'u1',
      scopes: ['read', 'admin'],
      store: admin,
    });

    const { proxy, arrived, release } = holdingSets(client());
    const slow = redisStore(proxy, { keyPrefix: prefix });
    const verifying = verifyApiKey(key, { store: slow, updateLastUsed: true });
    await arrived;
    await admin.update(id, { scopes: ['read'] });
    release();
    assert.equal((await verifying).valid, true);

    assert.deepEqual((await admin.getById(id)).scopes, ['read']);
    const again = await verifyApiKey(key, { store: admin, requiredScopes: ['admin'] });
    assert.equal(again.valid, false);
    assert.equal(again.reason, 'missing_scope');
  });

  test('lastUsedAt is read back, and a second verify inside the throttle window writes nothing', async () => {
    const store = redisStore(client(), { keyPrefix: ns('lu-throttle') });
    const { key, id } = await createApiKey({ prefix: 'sk_live', userId: 'u1', scopes: ['read'], store });
    await verifyApiKey(key, { store, updateLastUsed: true, now: 1_000_000 });
    assert.equal((await store.getById(id)).lastUsedAt, 1_000_000);
    assert.equal((await store.listByUser('u1'))[0].lastUsedAt, 1_000_000);
    await verifyApiKey(key, { store, updateLastUsed: true, now: 1_030_000 });
    assert.equal((await store.getById(id)).lastUsedAt, 1_000_000);
    await verifyApiKey(key, { store, updateLastUsed: true, now: 1_060_000 });
    assert.equal((await store.getById(id)).lastUsedAt, 1_060_000);
    await verifyApiKey(key, { store, updateLastUsed: true, lastUsedThrottleMs: 0, now: 1_060_001 });
    assert.equal((await store.getById(id)).lastUsedAt, 1_060_001);
  });
});

forEachRedisDriver('apikey update over redis', ({ test, client, ns }) => {
  test('two updates that cross both land', async () => {
    const prefix = ns('upd-cross');
    const admin = redisStore(client(), { keyPrefix: prefix });
    await admin.put(newRecord('id1', 'u1', { scopes: ['read', 'admin'], pepperVersion: 1 }));

    const { proxy, arrived, release } = holdingSets(client());
    const slow = redisStore(proxy, { keyPrefix: prefix });
    // A rehash that has read the record and is about to write it back.
    const rehash = slow.update('id1', { hash: 'y'.repeat(43), pepperVersion: 0 });
    await arrived;
    await admin.update('id1', { scopes: ['read'] });
    release();
    await rehash;

    const after = await admin.getById('id1');
    assert.deepEqual(after.scopes, ['read']);
    assert.equal(after.hash, 'y'.repeat(43));
    assert.equal(after.pepperVersion, 0);
  });
});
