/**
 * Live-Redis pass for the authorization-server stores, run against both
 * supported clients. Skipped unless REDIS_URL is set:
 *
 *   REDIS_URL=redis://localhost:6379 yarn workspace @exortek/oauth2 test
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';

import {
  createRedisAuthCodeStore,
  createRedisRefreshStore,
  createRedisDeviceStore,
  createRedisReplayStore,
} from '../../src/server/index.js';
import { createReplayGuard } from '../../src/server/security/replay.js';

forEachRedisDriver('oauth2 server stores', ({ test, client, ns, raw }) => {
  test('auth-code single-use consume', async () => {
    const store = createRedisAuthCodeStore(client(), { keyPrefix: ns('a') });
    await store.save('c1', { clientId: 'app', scope: ['read'] }, 5_000);

    assert.equal((await store.consume('c1')).clientId, 'app');
    assert.equal(await store.consume('c1'), undefined, 'a code must not be redeemable twice');
  });

  test('an authorization code carries its expiry into Redis', async () => {
    const keyPrefix = ns('b');
    const store = createRedisAuthCodeStore(client(), { keyPrefix });
    await store.save('c-ttl', { clientId: 'app' }, 60_000);

    const pttl = await raw.pttl(`${keyPrefix}code:c-ttl`);
    assert.ok(
      pttl > 0 && pttl <= 60_000,
      `an authorization code must expire on its own; got PTTL ${pttl} (-1 means it never expires)`,
    );
  });

  test('refresh rotate + revokeFamily', async () => {
    const store = createRedisRefreshStore(client(), { keyPrefix: ns('c') });
    const base = { familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 5_000 };

    await store.save({ ...base, token: 't1' });
    await store.rotate('t1', { ...base, token: 't2' });
    assert.equal((await store.get('t1')).used, true);

    await store.revokeFamily('f1');
    assert.equal((await store.get('t2')).revoked, true);
  });

  test('a refresh token written after its family was revoked reads as revoked', async () => {
    const keyPrefix = ns('c4');
    const store = createRedisRefreshStore(client(), { keyPrefix });
    const base = { clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };

    // A successor whose write lands after the members were walked.
    await store.save({ ...base, familyId: 'f1', token: 't1' });
    await store.revokeFamily('f1', 60_000);
    await store.save({ ...base, familyId: 'f1', token: 't2' });
    assert.equal((await store.get('t2')).revoked, true, 'a late successor must read as revoked');

    // The first refresh token of a family burned before it was minted.
    await store.revokeFamily('f2', 60_000);
    await store.save({ ...base, familyId: 'f2', token: 't3' });
    assert.equal((await store.get('t3')).revoked, true, 'a late first token must read as revoked');

    const pttl = await raw.pttl(`${keyPrefix}refresh:fam:f2`);
    assert.ok(pttl > 0 && pttl <= 60_000, `the family marker must expire with the family; got PTTL ${pttl}`);
  });

  test('a rotation racing a family revocation leaves no live token', async () => {
    const store = createRedisRefreshStore(client(), { keyPrefix: ns('c5') });
    const base = { familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };

    for (let round = 0; round < 20; round++) {
      const family = `f${round}`;
      await store.save({ ...base, familyId: family, token: `${family}-t0` });
      let current = `${family}-t0`;
      const rotations = (async () => {
        for (let i = 1; i <= 5; i++) {
          const next = `${family}-t${i}`;
          if (!(await store.rotate(current, { ...base, familyId: family, token: next }))) {
            return;
          }
          current = next;
        }
      })();
      await store.revokeFamily(family, 60_000);
      await rotations;
      const record = await store.get(current);
      assert.ok(!record || record.revoked === true, `round ${round}: ${current} survived the revocation`);
    }
  });

  test('refresh rotation keeps both tokens on a TTL', async () => {
    const keyPrefix = ns('c2');
    const store = createRedisRefreshStore(client(), { keyPrefix });
    const base = { familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };

    await store.save({ ...base, token: 't1' });
    await store.rotate('t1', { ...base, token: 't2' });
    for (const token of ['t1', 't2']) {
      const pttl = await raw.pttl(`${keyPrefix}refresh:${token}`);
      assert.ok(pttl > 0 && pttl <= 60_000, `${token} must keep an expiry; got PTTL ${pttl}`);
    }
  });

  test('refresh rotate is a compare-and-set across clients', async () => {
    const store = createRedisRefreshStore(client(), { keyPrefix: ns('c3') });
    const base = { familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };
    await store.save({ ...base, token: 't1' });

    const outcomes = await Promise.all([
      store.rotate('t1', { ...base, token: 't2a' }),
      store.rotate('t1', { ...base, token: 't2b' }),
    ]);
    assert.deepEqual(outcomes.sort(), [false, true]);
  });

  test('an expired refresh record reads as absent', async () => {
    const store = createRedisRefreshStore(client(), { keyPrefix: ns('d') });
    await store.save({ token: 't1', familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() - 1 });
    assert.equal(await store.get('t1'), null);
  });

  test('device updates keep the original expiry and redeem once', async () => {
    const keyPrefix = ns('e2');
    const store = createRedisDeviceStore(client(), { keyPrefix });
    await store.save(
      { deviceCode: 'd2', userCode: 'BCDF-2345', clientId: 'app', scope: [], status: 'pending' },
      60_000,
    );
    await store.update('d2', { status: 'approved', subject: 'u' });
    const pttl = await raw.pttl(`${keyPrefix}device:d:d2`);
    assert.ok(pttl > 0 && pttl <= 60_000, `update must keep the expiry; got PTTL ${pttl}`);
    assert.deepEqual((await store.getByDeviceCode('d2')).scope, []);

    const outcomes = await Promise.all([store.redeem('d2'), store.redeem('d2')]);
    assert.deepEqual(outcomes.sort(), [false, true]);
  });

  test('a claim resent after a lost reply still wins, and only once', async () => {
    // ioredis resends a command whose reply was lost to a dropped connection:
    // the first SET NX ran on the server, only the resent copy answers.
    const resending = new Proxy(client(), {
      get(target, prop) {
        const value = Reflect.get(target, prop, target);
        if (prop === 'set') {
          return async (...args) => {
            await value.apply(target, args);
            return value.apply(target, args);
          };
        }
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    const refresh = createRedisRefreshStore(resending, { keyPrefix: ns('g1') });
    const base = { familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };
    await refresh.save({ ...base, token: 't1' });
    assert.equal(await refresh.rotate('t1', { ...base, token: 't2' }), true);
    assert.equal(await refresh.rotate('t1', { ...base, token: 't3' }), false);

    const devices = createRedisDeviceStore(resending, { keyPrefix: ns('g2') });
    await devices.save(
      { deviceCode: 'd1', userCode: 'BCDF-6789', clientId: 'app', scope: [], status: 'pending' },
      60_000,
    );
    await devices.update('d1', { status: 'approved', subject: 'u' });
    assert.equal(await devices.redeem('d1'), true);

    const codes = createRedisAuthCodeStore(resending, { keyPrefix: ns('g3') });
    await codes.save('c1', { clientId: 'app' }, 60_000);
    assert.equal((await codes.redeem('c1')).replayed, false);
    assert.equal((await codes.redeem('c1')).replayed, true);
  });

  // The device code expires between the read and the write of an update.
  test('a device update racing the expiry does not bring the code back', async () => {
    const keyPrefix = ns('e3');
    const dk = `${keyPrefix}device:d:d3`;
    const c = client();
    const racing = new Proxy(c, {
      get(target, prop) {
        if (prop === 'get') {
          return async key => {
            const value = await target.get(key);
            if (key === dk) {
              await target.del(key);
            }
            return value;
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });
    await createRedisDeviceStore(c, { keyPrefix }).save(
      { deviceCode: 'd3', userCode: 'CDFG-3456', clientId: 'app', scope: [], status: 'pending' },
      60_000,
    );
    await createRedisDeviceStore(racing, { keyPrefix }).update('d3', { status: 'approved', subject: 'u' });
    assert.equal(Number(await raw.exists(dk)), 0);
  });

  test('a device record past its expiresAt reads as absent and cannot be redeemed', async () => {
    const keyPrefix = ns('e4');
    const store = createRedisDeviceStore(client(), { keyPrefix });
    const record = { deviceCode: 'd4', userCode: 'DFGH-4567', clientId: 'app', scope: [], status: 'approved' };
    // The key outlives the record's own expiry (written by a racing update).
    await raw.setWithTTL(`${keyPrefix}device:d:d4`, JSON.stringify({ ...record, expiresAt: Date.now() - 1 }), 60_000);
    assert.equal(await store.getByDeviceCode('d4'), undefined);
    assert.equal(await store.redeem('d4'), false);
  });

  test('replay store: a jti is seen once across guards', async () => {
    const store = createRedisReplayStore(client(), { keyPrefix: ns('f') });
    const nodeA = createReplayGuard(store);
    const nodeB = createReplayGuard(store);
    assert.equal(await nodeA.seen('dpop', 'jti-1', 60_000), false);
    assert.equal(await nodeB.seen('dpop', 'jti-1', 60_000), true);
  });

  test('device lookup + reverse-index cleanup', async () => {
    const store = createRedisDeviceStore(client(), { keyPrefix: ns('e') });
    await store.save({ deviceCode: 'd1', userCode: 'WXYZ-2345', clientId: 'app', scope: [], status: 'pending' }, 5_000);

    assert.equal((await store.getByUserCode('WXYZ-2345')).deviceCode, 'd1');
    await store.update('d1', { status: 'redeemed' });
    assert.equal(await store.getByUserCode('WXYZ-2345'), undefined);
  });
});
