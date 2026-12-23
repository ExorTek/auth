import { test } from 'node:test';
import assert from 'node:assert/strict';

import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { memoryStore } from '../../src/stores/memory.js';
import { MagicLinkError } from '../../src/errors.js';

function record(id, email, extras = {}) {
  return {
    id,
    email,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
    ...extras,
  };
}

test('put + getById round-trip', async () => {
  const store = memoryStore();
  try {
    await store.put(record('id1', 'a@x.com'));
    const r = await store.getById('id1');
    assert.equal(r.id, 'id1');
    assert.equal(r.email, 'a@x.com');
  } finally {
    store._stop();
  }
});

test('put stores a copy — caller mutation cannot escape', async () => {
  const store = memoryStore();
  try {
    const r = record('id1', 'a@x.com', { metadata: { a: 1 } });
    await store.put(r);
    r.metadata.a = 999; // mutate what the caller kept
    const back = await store.getById('id1');
    assert.equal(back.metadata.a, 1);
  } finally {
    store._stop();
  }
});

test('consume: first call true, subsequent false', async () => {
  const store = memoryStore();
  try {
    await store.put(record('id1', 'a@x.com'));
    assert.equal(await store.consume('id1'), true);
    assert.equal(await store.consume('id1'), false);
  } finally {
    store._stop();
  }
});

test('consume: unknown id → false', async () => {
  const store = memoryStore();
  try {
    assert.equal(await store.consume('missing'), false);
  } finally {
    store._stop();
  }
});

test('listByEmail: returns every record for the email', async () => {
  const store = memoryStore();
  try {
    await store.put(record('a', 'u@x.com'));
    await store.put(record('b', 'u@x.com'));
    await store.put(record('c', 'other@x.com'));
    const rows = await store.listByEmail('u@x.com');
    const ids = rows.map(r => r.id).sort();
    assert.deepEqual(ids, ['a', 'b']);
  } finally {
    store._stop();
  }
});

test('revokeByEmail: consumes every non-consumed record for the email', async () => {
  const store = memoryStore();
  try {
    await store.put(record('a', 'u@x.com'));
    await store.put(record('b', 'u@x.com'));
    await store.put(record('c', 'u@x.com'));
    await store.consume('a'); // already used
    const n = await store.revokeByEmail('u@x.com');
    assert.equal(n, 2);
  } finally {
    store._stop();
  }
});

test('incrRate: first call count=1, second count=2', async () => {
  const store = memoryStore();
  try {
    const a = await store.incrRate('u@x.com', 60_000);
    const b = await store.incrRate('u@x.com', 60_000);
    assert.equal(a.count, 1);
    assert.equal(b.count, 2);
  } finally {
    store._stop();
  }
});

test('incrRate: distinct emails are independent', async () => {
  const store = memoryStore();
  try {
    await store.incrRate('a@x.com', 60_000);
    const b = await store.incrRate('b@x.com', 60_000);
    assert.equal(b.count, 1);
  } finally {
    store._stop();
  }
});

test('incrRate: expired counter resets to 1', async () => {
  const store = memoryStore();
  try {
    await store.incrRate('u@x.com', 1);
    await new Promise(r => setTimeout(r, 10));
    const again = await store.incrRate('u@x.com', 60_000);
    assert.equal(again.count, 1);
  } finally {
    store._stop();
  }
});

test('memoryStore caps its size without evicting a pending link', async () => {
  const store = memoryStore({ maxRecords: 2, sweepMs: 1000 });
  try {
    const rec = (id, expiresAt, extra = {}) => ({ id, email: 'a@b.co', expiresAt, ...extra });
    await store.put(rec('1', Date.now() + 60_000));
    await store.put(rec('2', Date.now() + 60_000));
    await assert.rejects(store.put(rec('3', Date.now() + 60_000)), err => err.code === 'STORE_FULL');
    assert.equal(store._size(), 2);
    assert.equal((await store.getById('1')).id, '1');
  } finally {
    store._stop();
  }
});

test('memoryStore reclaims consumed and expired links to make room', async () => {
  const store = memoryStore({ maxRecords: 2, sweepMs: 1000 });
  try {
    const rec = (id, expiresAt) => ({ id, email: 'a@b.co', expiresAt });
    await store.put(rec('1', Date.now() + 60_000));
    await store.put(rec('2', Date.now() - 1)); // already expired
    await store.put(rec('3', Date.now() + 60_000));
    assert.equal(await store.getById('2'), null);
    await store.consume('1');
    await new Promise(r => setTimeout(r, 1050)); // the full-store sweep is rate limited to once a second
    await store.put(rec('4', Date.now() + 60_000));
    assert.equal(await store.getById('1'), null);
    assert.equal((await store.getById('3')).id, '3');
  } finally {
    store._stop();
  }
});

test('rejects a maxRecords that is not a positive integer and a sweepMs below 1000', () => {
  const bad = [
    { maxRecords: 0 },
    { maxRecords: 1.5 },
    { sweepMs: 0 },
    { sweepMs: -5 },
    { sweepMs: 1 },
    { sweepMs: 999 },
  ];
  for (const options of [...bad, { sweepMs: 1000.5 }]) {
    assert.throws(
      () => memoryStore(options),
      err => err instanceof MagicLinkError && err.code === 'INVALID_ARGUMENT',
      JSON.stringify(options),
    );
  }
});

// The Redis store gives a record without expiresAt a 60 s TTL, rejects one
// without an id, and has already dropped expired records when revoking.
test('a record put without expiresAt is swept after 60 s, like in Redis', async t => {
  t.mock.timers.enable({ apis: ['setInterval', 'Date'], now: 1_000_000 });
  const store = memoryStore({ sweepMs: 1_000 });
  try {
    await store.put({ id: 'id1', email: 'a@x.com', createdAt: Date.now() });
    t.mock.timers.tick(59_000);
    assert.ok(await store.getById('id1'));
    t.mock.timers.tick(2_000);
    assert.equal(await store.getById('id1'), null);
    assert.equal(store._size(), 0);
  } finally {
    store._stop();
  }
});

test('put rejects a record without a string id, like in Redis', async () => {
  const store = memoryStore();
  try {
    await assert.rejects(store.put({ email: 'a@x.com' }), err => err.code === 'INVALID_ARGUMENT');
  } finally {
    store._stop();
  }
});

test('revokeByEmail does not count records that already expired, like in Redis', async () => {
  const store = memoryStore();
  try {
    await store.put(record('old', 'a@x.com', { expiresAt: Date.now() - 1 }));
    await store.put(record('new', 'a@x.com'));
    assert.equal(await store.revokeByEmail('a@x.com'), 1);
  } finally {
    store._stop();
  }
});

test('memory store shares no object with its caller (same as Redis)', async () => {
  const store = memoryStore();
  await assertStoreIsolation({
    put: metadata => store.put({ id: 'id1', email: 'a@x.com', expiresAt: Date.now() + 60_000, metadata }),
    get: async () => (await store.getById('id1')).metadata,
  });
  await assertStoreIsolation({
    put: metadata => store.put({ id: 'id2', email: 'b@x.com', expiresAt: Date.now() + 60_000, metadata }),
    get: async () => (await store.listByEmail('b@x.com'))[0].metadata,
  });
  store._stop();
});

test('an expired record reads as absent and cannot be consumed, as on Redis', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const store = memoryStore();
  try {
    await store.put(record('id1', 'a@x.com', { expiresAt: Date.now() + 1000 }));
    await store.put(record('id2', 'a@x.com', { expiresAt: undefined }));
    t.mock.timers.tick(60_001);
    assert.equal(await store.getById('id1'), null);
    assert.equal(await store.getById('id2'), null, 'a record without expiresAt lives 60 s');
    assert.equal(await store.consume('id1'), false);
    assert.equal(await store.getAndConsume('id1'), null);
    assert.deepEqual(await store.listByEmail('a@x.com'), []);
  } finally {
    store._stop();
  }
});
