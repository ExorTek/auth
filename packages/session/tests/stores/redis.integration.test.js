/**
 * Live-Redis integration test, run against both supported clients.
 * Skipped unless REDIS_URL is set.
 *
 * Run locally against Docker:
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://localhost:6379 node --test \
 *     packages/session/tests/stores/redis.integration.test.js
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';
import { assertStoreIsolation } from '@exortek/shared/test-helpers/store-contract';

import { redisStore } from '../../src/stores/redis.js';
import { createSessionManager } from '../../src/index.js';

function makeRecord(overrides = {}) {
  const now = Date.now();
  return {
    sid: 's1',
    uid: 'u1',
    claims: {},
    issuedAt: now,
    expiresAt: now + 60_000,
    lastSeenAt: now,
    isAnonymous: false,
    revoked: false,
    ...overrides,
  };
}

forEachRedisDriver('session redis store', ({ test, client, ns, raw }) => {
  test('put + get + revoke round trip', async () => {
    const store = redisStore(client(), { keyPrefix: ns('a') });
    await store.put(makeRecord({ sid: 'x' }));

    assert.equal((await store.get('x')).sid, 'x');
    assert.equal(await store.revoke('x', 'logout'), true);

    const got = await store.get('x');
    assert.equal(got.revoked, true);
    assert.equal(got.revokedReason, 'logout');
  });

  test('revocation survives a racing lost-update from update()', async () => {
    const prefix = ns('b');
    const store = redisStore(client(), { keyPrefix: prefix });
    await store.put(makeRecord({ sid: 'x' }));

    // Worker A reads the pre-revoke copy...
    const stale = JSON.parse(await raw.get(`${prefix}x`));
    // ...worker B revokes...
    await store.revoke('x', 'stolen');
    // ...and worker A's write lands last with revoked: false.
    await raw.setWithTTL(`${prefix}x`, JSON.stringify({ ...stale, lastSeenAt: Date.now() }), 60_000);

    const got = await store.get('x');
    assert.equal(got.revoked, true, 'tombstone must keep the session revoked');
  });

  test('user index gets a TTL (no permanent u:<uid> sets)', async () => {
    const prefix = ns('c');
    const store = redisStore(client(), { keyPrefix: prefix });
    await store.put(makeRecord({ sid: 'x', uid: 'u9' }));

    const pttl = await raw.pttl(`${prefix}u:sess:u9`);
    assert.ok(pttl > 0, `expected a positive PTTL on the user index; got ${pttl}`);
    assert.ok(pttl <= 60_000, `TTL should match the session lifetime; got ${pttl}`);
  });

  test('index TTL only ever extends (GT semantics)', async () => {
    const prefix = ns('d');
    const store = redisStore(client(), { keyPrefix: prefix });
    await store.put(makeRecord({ sid: 'long', uid: 'u9', expiresAt: Date.now() + 120_000 }));
    const before = await raw.pttl(`${prefix}u:sess:u9`);

    // A shorter-lived session must not shorten the index TTL.
    await store.put(makeRecord({ sid: 'short', uid: 'u9', expiresAt: Date.now() + 5_000 }));
    const after = await raw.pttl(`${prefix}u:sess:u9`);

    assert.ok(after >= before - 1_000, `index TTL shrank from ${before} to ${after}`);
  });

  test('listByUser batches via MGET and prunes dead index entries', async () => {
    const prefix = ns('e');
    const store = redisStore(client(), { keyPrefix: prefix });
    await store.put(makeRecord({ sid: 'x', uid: 'u5' }));
    await store.put(makeRecord({ sid: 'y', uid: 'u5' }));

    // Simulate an expired record whose sid lingers in the set.
    await raw.sadd(`${prefix}u:sess:u5`, 'ghost');

    const list = await store.listByUser('u5');
    assert.deepEqual(list.map(r => r.sid).sort(), ['x', 'y']);

    const members = await raw.smembers(`${prefix}u:sess:u5`);
    assert.ok(!members.includes('ghost'), 'dead index entry should be pruned');
  });

  test('shares no object with its caller (same as memory)', async () => {
    const store = redisStore(client(), { keyPrefix: ns('contract') });
    await assertStoreIsolation({
      put: claims => store.put({ sid: 's1', uid: 'u1', claims, expiresAt: Date.now() + 60_000, lastSeenAt: 1 }),
      get: async () => (await store.get('s1')).claims,
    });
    await assertStoreIsolation({
      put: claims => store.put({ sid: 's2', uid: 'u2', claims, expiresAt: Date.now() + 60_000, lastSeenAt: 1 }),
      get: async () => (await store.listByUser('u2'))[0].claims,
    });
  });
});

forEachRedisDriver('session redis store — countActive', ({ test, client, ns, raw }) => {
  test('answers a limit hint from the index size; listByUser prunes revoked sids', async () => {
    const prefix = ns('n');
    const store = redisStore(client(), { keyPrefix: prefix });
    for (const sid of ['a', 'b', 'c']) {
      await store.put(makeRecord({ sid, uid: 'u1' }));
    }
    await store.revoke('a');

    assert.equal(await store.countActive('u1', { limit: 10 }), 3, 'upper bound below the limit');
    assert.equal(await store.countActive('u1', { limit: 3 }), 3, 'upper bound at the limit');
    assert.equal((await store.listByUser('u1')).length, 2);
    assert.deepEqual((await raw.smembers(`${prefix}u:sess:u1`)).sort(), ['b', 'c']);
    assert.equal(await store.countActive('u1'), 2);
  });
});

forEachRedisDriver('session redis store — revokeAllForUser racing rotate', ({ test, client, ns, raw }) => {
  const SECRET = 'thirty-two-byte-secret-for-session-tests';
  const cookie = token => ({ headers: { cookie: `__Host-sid=${encodeURIComponent(token)}` } });

  test('no session minted by a rotate() in flight survives', async () => {
    const prefix = ns('race');
    const make = () =>
      createSessionManager({
        secret: SECRET,
        ttl: '7d',
        idleTtl: '30m',
        store: redisStore(client(), { keyPrefix: prefix }),
      });
    const worker1 = make();
    const worker2 = make();
    let survivors = 0;
    for (let round = 0; round < 100; round++) {
      const uid = `user-${round}`;
      const first = await worker1.issue({ userId: uid });
      const [rotated] = await Promise.allSettled([
        worker1.rotate(cookie(first.token)),
        new Promise(resolve => setTimeout(resolve, round % 3)).then(() => worker2.revokeAllForUser(uid)),
      ]);
      if (rotated.status === 'fulfilled' && (await worker2.verify(cookie(rotated.value.token)))) {
        survivors++;
      }
    }
    assert.equal(survivors, 0);
  });
  test('revoking an admin from another worker ends their impersonation session', async () => {
    const prefix = ns('imp');
    const make = () =>
      createSessionManager({
        secret: SECRET,
        ttl: '7d',
        idleTtl: '30m',
        impersonation: true,
        impersonationAuthorize: () => true,
        store: redisStore(client(), { keyPrefix: prefix }),
      });
    const worker1 = make();
    const worker2 = make();
    const admin = await worker1.issue({ userId: 'admin' });
    const imp = await worker1.impersonate(cookie(admin.token), 'victim');
    assert.ok(await worker2.verify(cookie(imp.token)));
    await worker2.revokeAllForUser('admin');
    assert.equal(await worker1.verify(cookie(imp.token)), null);
    assert.ok((await raw.pttl(`${prefix}rb:admin`)) > 5 * 60_000);
  });
});
