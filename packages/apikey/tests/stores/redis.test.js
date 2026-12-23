import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { ApiKeyError, ErrorCode } from '../../src/index.js';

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

test('rejects a client that lacks the required methods', () => {
  assert.throws(
    () => redisStore({}),
    err => err instanceof ApiKeyError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('put + getById round-trip against a fake ioredis client', async () => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.put(newRecord('id1', 'u1'));
  const back = await store.getById('id1');
  assert.equal(back.id, 'id1');
  assert.equal(back.userId, 'u1');
});

test('getById: unknown → null', async () => {
  const store = redisStore(createFakeRedis());
  assert.equal(await store.getById('missing'), null);
});

test('getById: JSON parse errors → null', async () => {
  const client = createFakeRedis();
  await client.set('apikey:corrupt', '{not-json');
  const store = redisStore(client);
  assert.equal(await store.getById('corrupt'), null);
});

test('update: patches fields, returns updated record', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('id1', 'u1'));
  const updated = await store.update('id1', { name: 'Prod', lastUsedAt: 12345 });
  assert.equal(updated.name, 'Prod');
  assert.equal(updated.lastUsedAt, 12345);
});

test('update: userId change reshuffles the reverse index', async () => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.put(newRecord('id1', 'u1'));
  await store.update('id1', { userId: 'u2' });
  assert.deepEqual([...(client.sets.get('apikey:u:apikey:u1') ?? new Set())], []);
  assert.deepEqual([...(client.sets.get('apikey:u:apikey:u2') ?? new Set())], ['id1']);
});

test('revoke: flips revokedAt; second call is a no-op', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('id1', 'u1'));
  assert.equal(await store.revoke('id1', 'why'), true);
  const after = await store.getById('id1');
  assert.ok(after.revokedAt > 0);
  assert.equal(after.revokedReason, 'why');
  assert.equal(await store.revoke('id1'), false);
});

test('revokeAllForUser: revokes every non-revoked record for the user', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('a', 'u'));
  await store.put(newRecord('b', 'u'));
  await store.put(newRecord('c', 'u2'));
  const n = await store.revokeAllForUser('u');
  assert.equal(n, 2);
});

test('listByUser: returns every record for the user', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('a', 'u'));
  await store.put(newRecord('b', 'u'));
  const rows = await store.listByUser('u');
  const ids = rows.map(r => r.id).sort();
  assert.deepEqual(ids, ['a', 'b']);
});

test('listByUser: prunes dead-index references', async () => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.put(newRecord('alive', 'u'));
  // Force a dead reference: the set has "ghost" but no record blob.
  await client.sadd('apikey:u:apikey:u', 'ghost');
  const rows = await store.listByUser('u');
  const ids = rows.map(r => r.id).sort();
  assert.deepEqual(ids, ['alive']);
  // Dead reference should be pruned from the set now.
  const set = [...(client.sets.get('apikey:u:apikey:u') ?? [])].sort();
  assert.deepEqual(set, ['alive']);
});

test('camelCase fallback: works with node-redis v4 style sAdd / sMembers / mGet', async () => {
  const store = redisStore(createFakeRedis({ dialect: 'node-redis' }));
  await store.put(newRecord('id1', 'u1'));
  const back = await store.getById('id1');
  assert.equal(back.id, 'id1');
  const rows = await store.listByUser('u1');
  assert.equal(rows.length, 1);
});

test('keyPrefix override: prepended everywhere', async () => {
  const client = createFakeRedis();
  const store = redisStore(client, { keyPrefix: 'myapp:apikey:' });
  await store.put(newRecord('id1', 'u1'));
  assert.ok(client.kv.has('myapp:apikey:id1'));
  assert.ok(client.sets.has('myapp:apikey:u:apikey:u1'));
});

test('revoke: unknown id → false, without touching the store', async () => {
  const store = redisStore(createFakeRedis());
  assert.equal(await store.revoke('missing'), false);
});

test('revoke: a record lost to a stale update reports the tombstone time, not the read time', async t => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.put(newRecord('k1', 'u1'));
  const stale = client.kv.get('apikey:k1');

  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  assert.equal(await store.revoke('k1', 'leaked'), true);
  const revoked = await store.getById('k1');
  assert.equal(revoked.revokedAt, 1_000_000);

  // An in-flight update on another worker writes back the pre-revoke copy.
  client.kv.set('apikey:k1', stale);
  t.mock.timers.setTime(5_000_000);

  const read = await store.getById('k1');
  assert.equal(read.revokedAt, 1_000_000);
  assert.equal(read.revokedReason, 'leaked');
  const [listed] = await store.listByUser('u1');
  assert.equal(listed.revokedAt, 1_000_000);
});

test('revokeAllForUser: record and tombstone share one timestamp', async t => {
  const client = createFakeRedis();
  const store = redisStore(client);
  await store.put(newRecord('k1', 'u1'));
  await store.put(newRecord('k2', 'u1'));
  const stale = client.kv.get('apikey:k2');

  t.mock.timers.enable({ apis: ['Date'], now: 2_000_000 });
  assert.equal(await store.revokeAllForUser('u1', 'offboarded'), 2);
  client.kv.set('apikey:k2', stale);
  t.mock.timers.setTime(9_000_000);

  const read = await store.getById('k2');
  assert.equal(read.revokedAt, 2_000_000);
  assert.equal((await store.getById('k1')).revokedAt, 2_000_000);
});

test('concurrent revokes: exactly one caller is told it revoked the key', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('id1', 'u1'));
  const results = await Promise.all(Array.from({ length: 10 }, () => store.revoke('id1', 'race')));
  assert.equal(results.filter(Boolean).length, 1);
  const back = await store.getById('id1');
  assert.ok(back.revokedAt > 0);
  assert.equal(back.revokedReason, 'race');
});

test('revoke of an unknown id writes no tombstone', async () => {
  const client = createFakeRedis();
  const store = redisStore(client);
  assert.equal(await store.revoke('ghost'), false);
  assert.equal(await client.get('apikey:rev:ghost'), null);
});

test('concurrent revokeAllForUser: each key is counted once', async () => {
  const store = redisStore(createFakeRedis());
  await store.put(newRecord('a', 'u1'));
  await store.put(newRecord('b', 'u1'));
  const counts = await Promise.all(Array.from({ length: 5 }, () => store.revokeAllForUser('u1')));
  assert.equal(
    counts.reduce((sum, n) => sum + n, 0),
    2,
  );
});
