/**
 * Live-Redis integration for the blacklist / refresh registry.
 *
 * Runs against both supported clients — `ioredis` and `node-redis` — because
 * the store branches on the detected dialect for Lua and SET-with-TTL, and a
 * single-driver suite cannot see a mistake in the other branch.
 *
 * Local run:
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://127.0.0.1:6379 yarn workspace @exortek/jwt test
 */

import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';

import { forEachRedisDriver, ROTATION_NOT_ON_CLUSTER } from '@exortek/shared/test-helpers/redis-drivers';

import { createStore } from '../../src/stores.js';
import { create, revoke, revokeAll, rotate } from '../../src/token-pair.js';

const nowSec = () => Math.floor(Date.now() / 1000);

forEachRedisDriver('jwt redis store', ({ test, client, ns }) => {
  test('add + has + get round trip', async () => {
    const store = createStore('redis', { client: client(), keyPrefix: ns('a') });
    await store.add('jti-1', nowSec() + 60, { userId: 'u1' });

    assert.equal(await store.has('jti-1'), true);
    assert.equal(await store.has('jti-absent'), false);

    const record = await store.get('jti-1');
    assert.equal(record.metadata.userId, 'u1');
  });

  test('markUsed flips the record once and reports reuse on the second call', async () => {
    const store = createStore('redis', { client: client(), keyPrefix: ns('b') });
    await store.add('jti-2', nowSec() + 60, {});

    const first = await store.markUsed('jti-2', nowSec());
    assert.equal(first.swapped, true, 'first markUsed should win the CAS');

    const second = await store.markUsed('jti-2', nowSec());
    assert.equal(second.swapped, false, 'second markUsed must report the token as already used');
  });

  test('markUsed on an absent key resolves to null', async () => {
    const store = createStore('redis', { client: client(), keyPrefix: ns('c') });
    assert.equal(await store.markUsed('never-added', nowSec()), null);
  });

  test('delete removes the entry', async () => {
    const store = createStore('redis', { client: client(), keyPrefix: ns('d') });
    await store.add('jti-3', nowSec() + 60, {});
    await store.delete('jti-3');
    assert.equal(await store.has('jti-3'), false);
  });

  test('deleteAll sweeps entries matching a metadata filter', async () => {
    const store = createStore('redis', { client: client(), keyPrefix: ns('e') });
    await store.add('keep', nowSec() + 60, { familyId: 'f2' });
    await store.add('drop-1', nowSec() + 60, { familyId: 'f1' });
    await store.add('drop-2', nowSec() + 60, { familyId: 'f1' });

    assert.equal(await store.deleteAll({ familyId: 'f1' }), 2);
    assert.equal(await store.has('drop-1'), false);
    assert.equal(await store.has('keep'), true, 'a non-matching entry must survive');
  });
});

const tokenPairOptions = store => ({
  secret: { access: randomBytes(32), refresh: randomBytes(32) },
  access: { alg: 'HS256', expiresIn: '15m' },
  refresh: { expiresIn: '7d', store },
});

// Count the commands a call sends, by method name.
function counting(real) {
  const calls = [];
  const proxy = new Proxy(real, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof value !== 'function' || typeof prop !== 'string') {
        return value;
      }
      return (...args) => {
        calls.push(prop.toLowerCase());
        return value.apply(target, args);
      };
    },
  });
  return { proxy, calls };
}

forEachRedisDriver(
  'jwt token pair over redis',
  ({ test, client, ns }) => {
    test('issuing a pair is one atomic script', async () => {
      const { proxy, calls } = counting(client());
      const store = createStore('redis', { client: proxy, keyPrefix: ns('tp-create') });
      await create({ sub: 'u1' }, tokenPairOptions(store));
      assert.deepEqual(calls, ['eval']);
    });

    test('a rotation is one read and one atomic script', async () => {
      const { proxy, calls } = counting(client());
      const store = createStore('redis', { client: proxy, keyPrefix: ns('tp-rt') });
      const options = tokenPairOptions(store);
      const pair = await create({ sub: 'u1' }, options);
      calls.length = 0;
      const next = await rotate(pair.refreshToken, options);
      assert.equal(next.familyId, pair.familyId);
      assert.deepEqual(calls, ['get', 'eval']);
    });

    test('a rotation resent after a lost reply is not read as reuse', async () => {
      // ioredis resends a command whose reply was lost to a dropped connection,
      // so Redis runs the rotation script twice for one call.
      const real = client();
      const resending = new Proxy(real, {
        get(target, prop) {
          const value = Reflect.get(target, prop, target);
          if (prop === 'eval') {
            return async (...args) => {
              await value.apply(target, args);
              return value.apply(target, args);
            };
          }
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });
      const store = createStore('redis', { client: resending, keyPrefix: ns('tp-resend') });
      const options = tokenPairOptions(store);
      const pair = await create({ sub: 'u1' }, options);
      const next = await rotate(pair.refreshToken, options);
      assert.equal(next.familyId, pair.familyId);
      const after = await rotate(next.refreshToken, options);
      assert.equal(after.familyId, pair.familyId);
    });

    test('a failed mint of the successor leaves the refresh token usable', async () => {
      const store = createStore('redis', { client: client(), keyPrefix: ns('tp-fail') });
      const options = tokenPairOptions(store);
      const pair = await create({ sub: 'u1' }, options);
      const circular = {};
      circular.self = circular;
      await assert.rejects(() => rotate(pair.refreshToken, { ...options, payload: circular }));
      const retried = await rotate(pair.refreshToken, options);
      assert.equal(retried.familyId, pair.familyId);
      await assert.rejects(() => rotate(pair.refreshToken, options), { code: 'REFRESH_REUSED' });
    });

    test('concurrent rotations of one token never yield two live pairs', async () => {
      const store = createStore('redis', { client: client(), keyPrefix: ns('tp-race') });
      const options = tokenPairOptions(store);
      const pair = await create({ sub: 'u1' }, options);
      const results = await Promise.allSettled([1, 2, 3, 4].map(() => rotate(pair.refreshToken, options)));
      const rejected = results.filter(r => r.status === 'rejected');
      assert.ok(rejected.length >= 3);
      assert.ok(rejected.every(r => r.reason.code === 'REFRESH_REUSED'));
      for (const r of results.filter(r => r.status === 'fulfilled')) {
        await assert.rejects(() => rotate(r.value.refreshToken, options), { code: 'REVOKED' });
      }
    });

    test('a replay inside the grace window returns the same successor', async () => {
      const store = createStore('redis', { client: client(), keyPrefix: ns('tp-grace') });
      const options = { ...tokenPairOptions(store), reuseWindow: '30s' };
      const pair = await create({ sub: 'u1' }, options);
      const first = await rotate(pair.refreshToken, options);
      const replay = await rotate(pair.refreshToken, options);
      assert.equal(replay.refreshToken, first.refreshToken);
    });

    test('a familyId reused after reuse detection starts a family that rotates', async () => {
      const store = createStore('redis', { client: client(), keyPrefix: ns('tp-famid') });
      const options = tokenPairOptions(store);
      const first = await create({ sub: 'u1' }, { ...options, familyId: 'session-42' });
      await rotate(first.refreshToken, options);
      await assert.rejects(() => rotate(first.refreshToken, options), { code: 'REFRESH_REUSED' });
      await new Promise(resolve => setTimeout(resolve, 2));
      const relogin = await create({ sub: 'u1' }, { ...options, familyId: 'session-42' });
      const rotated = await rotate(relogin.refreshToken, options);
      assert.equal(rotated.familyId, 'session-42');
    });

    test('revokeAll stops a rotation that is in flight', async () => {
      // Hold the rotation script until revokeAll has run.
      let release;
      const gate = new Promise(resolve => (release = resolve));
      let reached;
      const arrived = new Promise(resolve => (reached = resolve));
      const real = client();
      let held = false;
      const gated = new Proxy(real, {
        get(target, prop, receiver) {
          const value = Reflect.get(target, prop, receiver);
          if (prop === 'eval' && !held) {
            return async (...args) => {
              if (!held && String(args[0]).includes('"successor"')) {
                held = true;
                reached();
                await gate;
              }
              return value.apply(target, args);
            };
          }
          return typeof value === 'function' ? value.bind(target) : value;
        },
      });
      const prefix = ns('tp-revoke-all');
      const store = createStore('redis', { client: gated, keyPrefix: prefix });
      const plain = createStore('redis', { client: real, keyPrefix: prefix });
      const options = tokenPairOptions(store);
      const first = await create({ sub: 'u1' }, options);
      const inFlight = rotate(first.refreshToken, options).then(
        pair => ({ pair }),
        error => ({ error }),
      );
      await arrived;
      await revokeAll(first.familyId, { store: plain });
      release();
      const result = await inFlight;
      const refused = err => ['REVOKED', 'REFRESH_REUSED'].includes(err.code);
      if (result.pair) {
        await assert.rejects(
          () => rotate(result.pair.refreshToken, { ...options, refresh: { ...options.refresh, store: plain } }),
          refused,
        );
      } else {
        assert.ok(refused(result.error), result.error.message);
      }
    });

    test('revoke of a token that was already rotated revokes its successor', async () => {
      const store = createStore('redis', { client: client(), keyPrefix: ns('tp-revoke') });
      const options = tokenPairOptions(store);
      const first = await create({ sub: 'u1' }, options);
      const second = await rotate(first.refreshToken, options);
      await revoke(first.refreshToken, { store });
      await assert.rejects(
        () => rotate(second.refreshToken, options),
        err => ['REVOKED', 'REFRESH_REUSED'].includes(err.code),
      );
    });
  },
  { notOnCluster: ROTATION_NOT_ON_CLUSTER },
);
