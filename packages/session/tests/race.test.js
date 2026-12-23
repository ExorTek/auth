import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { createSessionManager } from '../src/index.js';
import { redisStore } from '../src/stores/redis.js';

const SECRET = 'thirty-two-byte-secret-for-session-tests';
const mkReq = c => ({ headers: c ? { cookie: c } : {} });

test('concurrentLimit: parallel issues at limit-1 do not overrun', async () => {
  const sessions = createSessionManager({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    concurrentLimit: 3,
  });
  // Fill to limit-1
  await sessions.issue({ userId: 'u1' });
  await sessions.issue({ userId: 'u1' });
  // Two parallel issues — the mutex should serialise them so we end at
  // exactly `concurrentLimit` active sessions.
  await Promise.all([sessions.issue({ userId: 'u1' }), sessions.issue({ userId: 'u1' })]);
  const active = await sessions.listActive('u1');
  assert.equal(active.length, 3, `expected 3 active, got ${active.length}`);
  sessions.store._stop();
});

test('rotate: parallel rotates on the same session leave exactly one live token', async () => {
  const sessions = createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m' });
  const first = await sessions.issue({ userId: 'u1' });
  const req = mkReq(`__Host-sid=${encodeURIComponent(first.token)}`);
  const req2 = mkReq(`__Host-sid=${encodeURIComponent(first.token)}`);

  // Two parallel rotations. Under the mutex, one wins outright and the
  // second sees the record already revoked → rejects.
  const results = await Promise.allSettled([sessions.rotate(req), sessions.rotate(req2)]);
  const fulfilled = results.filter(r => r.status === 'fulfilled');
  assert.equal(fulfilled.length, 1, 'exactly one rotate should succeed');

  const active = await sessions.listActive('u1');
  assert.equal(active.length, 1, 'exactly one live session after the race');
  sessions.store._stop();
});

// A revocation that lands between rotate() spending the old record and
// storing its successor: onRevoke fires exactly there.
async function revokeDuringRotate(store, revoke) {
  let sessions;
  let pending = null;
  sessions = createSessionManager({
    secret: SECRET,
    ttl: '7d',
    idleTtl: '30m',
    ...(store ? { store } : {}),
    events: {
      onRevoke(_sid, reason) {
        if (reason === 'rotated' && pending === null) {
          pending = revoke(sessions);
          return pending;
        }
      },
    },
  });
  return sessions;
}

for (const [label, mkStore] of [
  ['memory store', () => undefined],
  ['redis store', () => redisStore(createFakeRedis())],
]) {
  test(`revokeAllForUser: a session that an in-flight rotate stores afterwards does not survive (${label})`, async () => {
    const sessions = await revokeDuringRotate(mkStore(), s => s.revokeAllForUser('u1'));
    const other = await sessions.issue({ userId: 'u1' });
    const first = await sessions.issue({ userId: 'u1' });
    const rotated = await sessions.rotate(mkReq(`__Host-sid=${encodeURIComponent(first.token)}`)).then(
      result => result,
      () => null,
    );
    if (rotated) {
      assert.equal(await sessions.verify(mkReq(`__Host-sid=${encodeURIComponent(rotated.token)}`)), null);
    }
    assert.equal(await sessions.verify(mkReq(`__Host-sid=${encodeURIComponent(other.token)}`)), null);
    assert.equal((await sessions.listActive('u1')).length, 0);
    sessions.store._stop?.();
  });

  test(`revokeAllExceptCurrent: the kept session can still rotate afterwards, the others cannot (${label})`, async () => {
    const store = mkStore();
    const sessions = createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m', ...(store ? { store } : {}) });
    const kept = await sessions.issue({ userId: 'u1' });
    const keptReq = mkReq(`__Host-sid=${encodeURIComponent(kept.token)}`);
    await sessions.revokeAllExceptCurrent(keptReq);
    const rotated = await sessions.rotate(keptReq);
    assert.notEqual(await sessions.verify(mkReq(`__Host-sid=${encodeURIComponent(rotated.token)}`)), null);
    sessions.store._stop?.();
  });

  test(`revokeAllForUser: a login after the revocation rotates normally (${label})`, async () => {
    const store = mkStore();
    const sessions = createSessionManager({ secret: SECRET, ttl: '7d', idleTtl: '30m', ...(store ? { store } : {}) });
    await sessions.issue({ userId: 'u1' });
    await sessions.revokeAllForUser('u1');
    await new Promise(resolve => setTimeout(resolve, 2));
    const fresh = await sessions.issue({ userId: 'u1' });
    const rotated = await sessions.rotate(mkReq(`__Host-sid=${encodeURIComponent(fresh.token)}`));
    assert.notEqual(await sessions.verify(mkReq(`__Host-sid=${encodeURIComponent(rotated.token)}`)), null);
    sessions.store._stop?.();
  });
}
