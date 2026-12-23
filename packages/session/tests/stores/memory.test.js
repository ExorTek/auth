import { test } from 'node:test';
import assert from 'node:assert/strict';
import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { memoryStore } from '../../src/stores/memory.js';
import { createSessionManager } from '../../src/index.js';

function makeRecord(overrides = {}) {
  const now = Date.now();
  return {
    sid: overrides.sid ?? `sid-${Math.random().toString(36).slice(2, 8)}`,
    uid: overrides.uid ?? 'u1',
    claims: overrides.claims ?? {},
    issuedAt: now,
    expiresAt: overrides.expiresAt ?? now + 60_000,
    lastSeenAt: overrides.lastSeenAt ?? now,
    isAnonymous: overrides.uid === null,
    revoked: false,
    ...overrides,
  };
}

test('put + get round trip', async () => {
  const store = memoryStore();
  const rec = makeRecord({ sid: 'a1' });
  await store.put(rec);
  assert.deepEqual(await store.get('a1'), rec);
  store._stop();
});

test('get: missing sid returns null', async () => {
  const store = memoryStore();
  assert.equal(await store.get('missing'), null);
  store._stop();
});

test('update: merge-patches an existing record', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'x', claims: { role: 'user' } }));
  const updated = await store.update('x', { claims: { role: 'admin' } });
  assert.equal(updated.claims.role, 'admin');
  assert.equal((await store.get('x')).claims.role, 'admin');
  store._stop();
});

test('update: returns null for missing sid', async () => {
  const store = memoryStore();
  assert.equal(await store.update('missing', { claims: {} }), null);
  store._stop();
});

test('revoke: marks and persists reason', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'v', uid: 'u1' }));
  assert.equal(await store.revoke('v', 'logout'), true);
  const rec = await store.get('v');
  assert.equal(rec.revoked, true);
  assert.equal(rec.revokedReason, 'logout');
  store._stop();
});

test('revoke: missing sid returns false', async () => {
  const store = memoryStore();
  assert.equal(await store.revoke('missing'), false);
  store._stop();
});

test('revokeAllForUser: kills every session for user', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'c', uid: 'u2' }));
  assert.equal(await store.revokeAllForUser('u1', 'compromise'), 2);
  assert.equal((await store.get('a')).revoked, true);
  assert.equal((await store.get('b')).revoked, true);
  assert.equal((await store.get('c')).revoked, false);
  store._stop();
});

test('revokeAllExcept: keeps the named sid', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'c', uid: 'u1' }));
  assert.equal(await store.revokeAllExcept('u1', 'b'), 2);
  assert.equal((await store.get('a')).revoked, true);
  assert.equal((await store.get('b')).revoked, false);
  assert.equal((await store.get('c')).revoked, true);
  store._stop();
});

test('listByUser: only active + newest first', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'old', uid: 'u1', lastSeenAt: 1000 }));
  await store.put(makeRecord({ sid: 'new', uid: 'u1', lastSeenAt: 5000 }));
  await store.put(makeRecord({ sid: 'expired', uid: 'u1', expiresAt: Date.now() - 1 }));
  const revoked = makeRecord({ sid: 'revoked', uid: 'u1' });
  await store.put(revoked);
  await store.revoke('revoked');
  const list = await store.listByUser('u1');
  assert.deepEqual(
    list.map(r => r.sid),
    ['new', 'old'],
  );
  store._stop();
});

test('countActive: does not count revoked / expired', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1', expiresAt: Date.now() - 1 }));
  const r = makeRecord({ sid: 'c', uid: 'u1' });
  await store.put(r);
  await store.revoke('c');
  assert.equal(await store.countActive('u1'), 1);
  store._stop();
});

test('anonymous records skip the user index', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'g', uid: null }));
  assert.equal(await store.countActive('anything'), 0);
  const rec = await store.get('g');
  assert.equal(rec.uid, null);
  store._stop();
});

test('rejects bad maxSessions / sweepMs at construction', () => {
  assert.throws(() => memoryStore({ maxSessions: 0 }));
  assert.throws(() => memoryStore({ sweepMs: 100 }));
});

test('LRU eviction when maxSessions hit', async () => {
  const store = memoryStore({ maxSessions: 3 });
  await store.put(makeRecord({ sid: 'a', uid: 'u1', lastSeenAt: 1 }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1', lastSeenAt: 2 }));
  await store.put(makeRecord({ sid: 'c', uid: 'u1', lastSeenAt: 3 }));
  await store.put(makeRecord({ sid: 'd', uid: 'u1', lastSeenAt: 4 }));
  assert.equal(await store.get('a'), null, 'oldest evicted');
  assert.ok(await store.get('d'));
  store._stop();
});

test('eviction prefers expired garbage, then anonymous, over authenticated sessions', async () => {
  const store = memoryStore({ maxSessions: 3, sweepMs: 60_000 });
  const now = Date.now();
  // Oldest = authenticated; middle = expired; newest = anonymous.
  await store.put(makeRecord({ sid: 'auth', uid: 'u1', lastSeenAt: now - 3000 }));
  await store.put(makeRecord({ sid: 'dead', uid: 'u2', lastSeenAt: now - 2000, expiresAt: now - 1 }));
  await store.put(makeRecord({ sid: 'anon', uid: null, isAnonymous: true, lastSeenAt: now - 1000 }));

  // 4th put: expired 'dead' should be swept — both live sessions survive.
  await store.put(makeRecord({ sid: 'new1', uid: 'u3' }));
  assert.equal(await store.get('dead'), null);
  assert.ok(await store.get('auth'));
  assert.ok(await store.get('anon'));

  // 5th put: no garbage left — the anonymous session goes, NOT the
  // older authenticated one.
  await store.put(makeRecord({ sid: 'new2', uid: 'u4' }));
  assert.equal(await store.get('anon'), null);
  assert.ok(await store.get('auth'));
  store._stop();
});

test('update(lastSeenAt) refreshes LRU position', async () => {
  const store = memoryStore({ maxSessions: 2, sweepMs: 60_000 });
  const now = Date.now();
  await store.put(makeRecord({ sid: 'a', uid: null, isAnonymous: true, lastSeenAt: now - 2000 }));
  await store.put(makeRecord({ sid: 'b', uid: null, isAnonymous: true, lastSeenAt: now - 1000 }));
  // Touch 'a' — it becomes most-recently-seen, so 'b' is now the victim.
  await store.update('a', { lastSeenAt: now });
  await store.put(makeRecord({ sid: 'c', uid: null, isAnonymous: true }));
  assert.ok(await store.get('a'));
  assert.equal(await store.get('b'), null);
  store._stop();
});

test('one account cannot fill the store and evict other users', async () => {
  const store = memoryStore({ maxSessions: 20, maxSessionsPerUser: 5 });
  await store.put(makeRecord({ sid: 'victim', uid: 'victim' }));
  for (let i = 0; i < 100; i++) {
    await store.put(makeRecord({ sid: `atk-${i}`, uid: 'attacker' }));
  }
  assert.notEqual(await store.get('victim'), null);
  assert.equal(await store.countActive('attacker'), 5);
  // The attacker keeps its newest sessions; the oldest are the ones dropped.
  assert.equal(await store.get('atk-0'), null);
  assert.notEqual(await store.get('atk-99'), null);
  store._stop();
});

test('maxSessionsPerUser defaults to a finite cap and rejects bad values', async () => {
  const store = memoryStore({ maxSessions: 1000 });
  for (let i = 0; i < 60; i++) {
    await store.put(makeRecord({ sid: `s-${i}`, uid: 'u1' }));
  }
  assert.equal(await store.countActive('u1'), 50);
  store._stop();
  assert.throws(() => memoryStore({ maxSessionsPerUser: 0 }));
  assert.throws(() => memoryStore({ maxSessionsPerUser: 1.5 }));
});

test('records are copied in and out: caller mutations never reach the store', async () => {
  const store = memoryStore();
  const rec = makeRecord({ sid: 'c1', claims: { role: 'user' } });
  await store.put(rec);
  rec.claims.role = 'admin';
  const got = await store.get('c1');
  assert.equal(got.claims.role, 'user');
  got.claims.role = 'root';
  assert.equal((await store.get('c1')).claims.role, 'user');
  store._stop();
});

test('listByUser and update return copies too', async () => {
  const store = memoryStore();
  await store.put(makeRecord({ sid: 'c2', uid: 'u9', claims: { n: 1 } }));
  (await store.listByUser('u9'))[0].claims.n = 2;
  const updated = await store.update('c2', { lastSeenAt: Date.now() });
  updated.claims.n = 3;
  assert.equal((await store.get('c2')).claims.n, 1);
  store._stop();
});

test('a full store evicts the busiest user, not the globally oldest session', async () => {
  const store = memoryStore({ maxSessions: 5 });
  await store.put(makeRecord({ sid: 'b', uid: 'b' }));
  await store.put(makeRecord({ sid: 'c', uid: 'c' }));
  for (const sid of ['a1', 'a2', 'a3']) {
    await store.put(makeRecord({ sid, uid: 'a' }));
  }

  await store.put(makeRecord({ sid: 'd', uid: 'd' }));
  assert.equal(await store.get('a1'), null, "the busiest user's oldest session goes");
  for (const sid of ['b', 'c', 'a2', 'a3', 'd']) {
    assert.ok(await store.get(sid), sid);
  }
  store._stop();
});

test('the busiest user loses their least-recently-used session, not the first issued', async () => {
  const store = memoryStore({ maxSessions: 4 });
  await store.put(makeRecord({ sid: 'b', uid: 'b' }));
  for (const sid of ['a1', 'a2', 'a3']) {
    await store.put(makeRecord({ sid, uid: 'a' }));
  }
  await store.update('a1', { lastSeenAt: Date.now() });

  await store.put(makeRecord({ sid: 'c', uid: 'c' }));
  assert.equal(await store.get('a2'), null);
  assert.ok(await store.get('a1'));
  assert.ok(await store.get('b'));
  store._stop();
});

test('anonymous sessions are still evicted before the busiest user', async () => {
  const store = memoryStore({ maxSessions: 4 });
  for (const sid of ['a1', 'a2', 'a3']) {
    await store.put(makeRecord({ sid, uid: 'a' }));
  }
  await store.put(makeRecord({ sid: 'anon', uid: null, isAnonymous: true }));

  await store.put(makeRecord({ sid: 'b', uid: 'b' }));
  assert.equal(await store.get('anon'), null);
  assert.equal(await store.countActive('a'), 3);
  store._stop();
});

test('users tied for busiest are picked in the order they reached that count', async () => {
  const store = memoryStore({ maxSessions: 5 });
  await store.put(makeRecord({ sid: 'solo', uid: 'solo' }));
  for (const [sid, uid] of [
    ['x1', 'x'],
    ['y1', 'y'],
    ['x2', 'x'],
    ['y2', 'y'],
  ]) {
    await store.put(makeRecord({ sid, uid }));
  }

  await store.put(makeRecord({ sid: 'n1', uid: 'n1' }));
  assert.equal(await store.get('x1'), null, 'x reached two sessions first');
  await store.put(makeRecord({ sid: 'n2', uid: 'n2' }));
  assert.equal(await store.get('y1'), null, 'y is now the only busiest user');
  assert.ok(await store.get('solo'));
  store._stop();
});

test('with one session per user a full store falls back to global LRU', async () => {
  const store = memoryStore({ maxSessions: 3 });
  for (const uid of ['a', 'b', 'c']) {
    await store.put(makeRecord({ sid: uid, uid }));
  }
  await store.update('a', { lastSeenAt: Date.now() });

  await store.put(makeRecord({ sid: 'd', uid: 'd' }));
  assert.equal(await store.get('b'), null);
  assert.ok(await store.get('a'));
  assert.ok(await store.get('c'));
  store._stop();
});

test('busiest-user tracking follows uid changes and sweeps', async () => {
  const store = memoryStore({ maxSessions: 4 });
  await store.put(makeRecord({ sid: 'b', uid: 'b' }));
  await store.put(makeRecord({ sid: 'a1', uid: 'a' }));
  await store.put(makeRecord({ sid: 'a2', uid: 'a' }));
  await store.put(makeRecord({ sid: 'a3', uid: 'a' }));
  await store.update('a2', { uid: 'c' });
  await store.update('a3', { uid: 'c' });
  await store.update('a1', { uid: 'c' });

  await store.put(makeRecord({ sid: 'd', uid: 'd' }));
  assert.equal(await store.get('a2'), null, 'c holds three sessions and pays');
  assert.ok(await store.get('b'));
  store._stop();
});

test('memory store shares no object with its caller (same as Redis)', async () => {
  const store = memoryStore();
  await assertStoreIsolation({
    put: claims => store.put({ sid: 's1', uid: 'u1', claims, expiresAt: Date.now() + 60_000, lastSeenAt: 1 }),
    get: async () => (await store.get('s1')).claims,
  });
  await assertStoreIsolation({
    put: claims => store.put({ sid: 's2', uid: 'u2', claims, expiresAt: Date.now() + 60_000, lastSeenAt: 1 }),
    get: async () => (await store.listByUser('u2'))[0].claims,
  });
  store._stop?.();
});

test('rotations of one device never evict the other device at the per-user cap', async () => {
  const SECRET = 'thirty-two-byte-secret-for-session-tests';
  const store = memoryStore({ maxSessionsPerUser: 50 });
  const sessions = createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m', store });
  const cookie = token => ({ headers: { cookie: `__Host-sid=${encodeURIComponent(token)}` } });
  const laptop = await sessions.issue({ userId: 'u' });
  let phone = await sessions.issue({ userId: 'u' });
  for (let i = 0; i < 60; i++) {
    phone = await sessions.rotate(cookie(phone.token));
  }
  assert.ok(await sessions.verify(cookie(laptop.token)), 'laptop session still valid');
  assert.equal(await store.countActive('u'), 2);
  // A revoked record still answers as revoked until the sweep.
  const old = await store.get(laptop.session.id);
  assert.equal(old.revoked, false);
  await sessions.revokeById(laptop.session.id);
  assert.ok((await store.get(laptop.session.id)).revoked);
  store._stop();
});
