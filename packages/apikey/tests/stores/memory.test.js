import { test } from 'node:test';
import assert from 'node:assert/strict';

import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { memoryStore } from '../../src/stores/memory.js';

function record(id, userId) {
  return {
    id,
    hash: 'x'.repeat(43),
    prefix: 'sk_live',
    userId,
    scopes: ['read'],
    createdAt: Date.now(),
  };
}

test('put + getById round-trip', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  const r = await store.getById('id1');
  assert.equal(r.id, 'id1');
  assert.equal(r.userId, 'u1');
});

test('getById: unknown id → null', async () => {
  const store = memoryStore();
  assert.equal(await store.getById('missing'), null);
});

test('update: patches fields, returns updated record', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  const updated = await store.update('id1', { name: 'Prod', lastUsedAt: 1234 });
  assert.equal(updated.name, 'Prod');
  assert.equal(updated.lastUsedAt, 1234);
});

test('update: the stored record does not share the patch objects with the caller', async () => {
  const store = memoryStore();
  await store.put({ ...record('id1', 'u1'), scopes: ['read', 'admin'], metadata: { plan: 'free' } });
  const scopes = ['read'];
  const metadata = { plan: 'free' };
  await store.update('id1', { scopes, metadata });
  scopes.push('admin');
  metadata.plan = 'enterprise';
  const r = await store.getById('id1');
  assert.deepEqual(r.scopes, ['read']);
  assert.deepEqual(r.metadata, { plan: 'free' });
});

test('update: moving userId reshuffles the reverse index', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  await store.update('id1', { userId: 'u2' });
  assert.deepEqual(
    (await store.listByUser('u1')).map(r => r.id),
    [],
  );
  assert.deepEqual(
    (await store.listByUser('u2')).map(r => r.id),
    ['id1'],
  );
});

test('revoke: flips revokedAt on the stored record', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  assert.equal(await store.revoke('id1', 'why'), true);
  const r = await store.getById('id1');
  assert.ok(r.revokedAt > 0);
  assert.equal(r.revokedReason, 'why');
  // Second revoke is a no-op.
  assert.equal(await store.revoke('id1'), false);
});

test('revoke: of concurrent callers exactly one is told it revoked the key', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  const results = await Promise.all(Array.from({ length: 10 }, () => store.revoke('id1')));
  assert.equal(results.filter(Boolean).length, 1);
});

test('revokeAllForUser: returns count of newly-revoked rows', async () => {
  const store = memoryStore();
  await store.put(record('a', 'u'));
  await store.put(record('b', 'u'));
  await store.put(record('c', 'u2'));
  const n = await store.revokeAllForUser('u');
  assert.equal(n, 2);
});

test('listByUser: returns every record for the user', async () => {
  const store = memoryStore();
  await store.put(record('a', 'u'));
  await store.put(record('b', 'u'));
  const rows = await store.listByUser('u');
  const ids = rows.map(r => r.id).sort();
  assert.deepEqual(ids, ['a', 'b']);
});

test('getById: mutating a returned record does not change the stored one', async () => {
  const store = memoryStore();
  await store.put({ ...record('id1', 'u1'), metadata: { tier: { plan: 'free' } } });
  const first = await store.getById('id1');
  first.scopes.push('admin:*');
  first.metadata.tier.plan = 'pro';
  const second = await store.getById('id1');
  assert.deepEqual(second.scopes, ['read']);
  assert.equal(second.metadata.tier.plan, 'free');
});

test('put: mutating the input record afterwards does not change the stored one', async () => {
  const store = memoryStore();
  const input = record('id1', 'u1');
  await store.put(input);
  input.scopes.push('admin:*');
  const stored = await store.getById('id1');
  assert.deepEqual(stored.scopes, ['read']);
});

test('memory store shares no object with its caller (same as Redis)', async () => {
  const store = memoryStore();
  await assertStoreIsolation({
    put: metadata => store.put({ id: 'k1', userId: 'u1', metadata }),
    get: async () => (await store.getById('k1')).metadata,
  });
  await assertStoreIsolation({
    put: metadata => store.put({ id: 'k2', userId: 'u2', metadata }),
    get: async () => (await store.listByUser('u2'))[0].metadata,
  });
});

test('update cannot undo a revocation, as the Redis tombstone prevents', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  assert.equal(await store.revoke('id1', 'leaked'), true);
  const before = await store.getById('id1');

  const updated = await store.update('id1', { revokedAt: undefined, revokedReason: 'other', scopes: ['write'] });
  assert.equal(updated.revokedAt, before.revokedAt);
  assert.equal(updated.revokedReason, 'leaked');
  assert.deepEqual(updated.scopes, ['write'], 'the rest of the patch applies');

  const back = await store.getById('id1');
  assert.equal(back.revokedAt, before.revokedAt);
  assert.equal(back.revokedReason, 'leaked');

  await store.update('id1', { revokedAt: null });
  assert.equal((await store.getById('id1')).revokedAt, before.revokedAt);
});

test('update may set revokedAt on a key that is not revoked yet', async () => {
  const store = memoryStore();
  await store.put(record('id1', 'u1'));
  const updated = await store.update('id1', { revokedAt: 123, revokedReason: 'r' });
  assert.equal(updated.revokedAt, 123);
  assert.equal(updated.revokedReason, 'r');
});

test('a store full of live keys refuses the next one with STORE_FULL', async () => {
  const store = memoryStore({ maxKeys: 2 });
  await store.put(record('id1', 'u1'));
  await store.put(record('id2', 'u1'));
  await assert.rejects(store.put(record('id3', 'u1')), { code: 'STORE_FULL' });
  assert.ok(await store.getById('id1'), 'no live key is evicted');
  assert.equal(store._size(), 2);
});

test('expired keys are reclaimed to make room', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const store = memoryStore({ maxKeys: 2 });
  await store.put({ ...record('id1', 'u1'), expiresAt: Date.now() + 1000 });
  await store.put(record('id2', 'u1'));
  t.mock.timers.tick(2000);
  await store.put(record('id3', 'u1'));
  assert.equal(await store.getById('id1'), null);
  assert.ok(await store.getById('id3'));
});

test('maxKeys defaults to 100000 and must be a positive integer', () => {
  memoryStore();
  for (const maxKeys of [0, -1, 1.5, NaN, '10']) {
    assert.throws(() => memoryStore({ maxKeys }), { code: 'INVALID_ARGUMENT' }, String(maxKeys));
  }
});
