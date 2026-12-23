/**
 * Live-Redis integration for the shared registry store, run against both
 * supported clients. Skipped unless REDIS_URL is set.
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://localhost:6379 node --test \
 *     packages/shared/tests/registry-store.redis.integration.test.js
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver, ROTATION_NOT_ON_CLUSTER } from '../test-helpers/redis-drivers.js';
import { assertStoreIsolation } from '../test-helpers/store-contract.js';
import { createRedisRegistryStore } from '../src/registry-store.js';

class StoreError extends Error {
  constructor(code, message, extra) {
    super(message, extra);
    this.code = code;
  }
}
const binding = { StoreError, storeErrorCode: 'STORE_ERROR', defaultKeyPrefix: 'reg:' };
const future = () => Math.floor(Date.now() / 1000) + 600;

forEachRedisDriver('registry store over redis', ({ test, client, ns, raw }) => {
  const mkStore = suffix => createRedisRegistryStore(binding, { client: client(), keyPrefix: ns(suffix) });

  // A client whose connection drops after Redis ran a script but before the
  // reply arrived: ioredis resends the command by default, so the script runs
  // twice and only the second reply reaches the store.
  const resending = () =>
    new Proxy(client(), {
      get(target, prop) {
        if (prop === 'eval') {
          return async (...args) => {
            await target.eval(...args);
            return target.eval(...args);
          };
        }
        const value = Reflect.get(target, prop, target);
        return typeof value === 'function' ? value.bind(target) : value;
      },
    });

  test('a resent markUsed still reports the swap it made', async () => {
    const store = createRedisRegistryStore(binding, { client: resending(), keyPrefix: ns('resend-mark') });
    await store.add('r', future(), { familyId: 'f', usedAt: null });
    const result = await store.markUsed('r', 1000);
    assert.equal(result.swapped, true);
    assert.equal(result.record.metadata.usedAt, 1000);
    assert.equal((await store.markUsed('r', 1001)).swapped, false);
  });

  test('a resent rotate still reports the rotation it made', { notOnCluster: ROTATION_NOT_ON_CLUSTER }, async () => {
    const store = createRedisRegistryStore(binding, { client: resending(), keyPrefix: ns('resend-rot') });
    await store.add('p', future(), { familyId: 'f', payload: {}, usedAt: null });
    const child = { key: 'c', expiresAt: future(), metadata: { familyId: 'f', payload: {}, usedAt: null } };
    const result = await store.rotate('p', 1000, child, { successor: 'abc' });
    assert.equal(result.outcome, 'rotated');
    assert.equal(result.record.metadata.successor, 'abc');
    assert.equal(await store.has('c'), true);
    assert.equal((await store.rotate('p', 1001, { ...child, key: 'c2' })).outcome, 'used');
  });

  test('markUsed leaves the stored metadata byte-for-byte intact', async () => {
    const store = mkStore('intact');
    const payload = { roles: [], id: 12345678901234567, ratio: 0.1, nested: { list: [] } };
    await store.add('r', future(), { familyId: 'f', payload, usedAt: null });

    const first = await store.markUsed('r', 1000);
    assert.equal(first.swapped, true);
    assert.deepEqual(first.record.metadata.payload, payload);
    assert.equal(first.record.metadata.usedAt, 1000);

    const again = await store.get('r');
    assert.deepEqual(again.metadata.payload, payload);
    assert.equal(again.metadata.usedAt, 1000);
  });

  test('markUsed swaps exactly once and keeps the TTL', async () => {
    const store = mkStore('once');
    await store.add('r', future(), { familyId: 'f' });
    const results = await Promise.all([1, 2, 3, 4].map(n => store.markUsed('r', n)));
    assert.equal(results.filter(r => r.swapped).length, 1);
    const pttl = Number(await raw.pttl(`${ns('once')}r`));
    assert.ok(pttl > 500_000, `TTL kept (${pttl})`);
  });

  test('markUsed works on a record added without metadata', async () => {
    const store = mkStore('nometa');
    await store.add('r', future());
    const result = await store.markUsed('r', 42);
    assert.equal(result.swapped, true);
    assert.equal(result.record.metadata.usedAt, 42);
    assert.equal((await store.markUsed('r', 43)).swapped, false);
  });

  test('a record stamped by an earlier version stays used', async () => {
    const store = mkStore('legacy');
    const key = `${ns('legacy')}r`;
    await raw.setWithTTL(key, JSON.stringify({ expiresAt: future(), metadata: { familyId: 'f', usedAt: 7 } }), 600_000);
    const result = await store.markUsed('r', 99);
    assert.equal(result.swapped, false);
    assert.equal(result.record.metadata.usedAt, 7);
  });

  test('deleteAll refuses an empty filter or an undefined filter value', async () => {
    const store = mkStore('filter');
    await store.add('a', future(), { familyId: 'f', userId: 'u' });
    await store.add('b', future(), { familyId: 'g' });
    for (const filter of [{}, { userId: undefined }]) {
      await assert.rejects(() => store.deleteAll(filter), { code: 'STORE_ERROR' });
    }
    assert.equal(await store.has('a'), true);
    assert.equal(await store.has('b'), true);
  });

  test('shares no object with its caller', async () => {
    const store = mkStore('isolation');
    await assertStoreIsolation({
      put: data => store.add('k', future(), { data }),
      get: async () => (await store.get('k')).metadata.data,
    });
  });

  test('add with a family and deleteAll({ familyId }) work on this topology', async () => {
    // On a cluster the record and its family index sit in different slots,
    // so add must not write both from one script, whichever driver it is.
    const store = mkStore('fam-topo');
    await store.add('a', future(), { familyId: 'f', usedAt: null });
    await store.add('b', future(), { familyId: 'f', usedAt: null });
    assert.equal(await store.deleteAll({ familyId: 'f' }), 2);
    assert.equal(await store.has('a'), false);
  });

  test('markUsed on a missing key returns null', async () => {
    assert.equal(await mkStore('missing').markUsed('nope', 1), null);
  });

  test('deleteAll removes matching records, used or not', async () => {
    const store = mkStore('family');
    await store.add('a', future(), { familyId: 'x' });
    await store.add('b', future(), { familyId: 'x' });
    await store.add('c', future(), { familyId: 'y' });
    await store.markUsed('a', 5);
    assert.equal(await store.deleteAll({ familyId: 'x' }), 2);
    assert.equal(await store.has('a'), false);
    assert.equal(await store.has('c'), true);
  });

  test('deleteAll does not treat glob characters in the prefix as wildcards', async () => {
    const wide = createRedisRegistryStore(binding, { client: client(), keyPrefix: `${ns('glob')}*:` });
    const neighbour = createRedisRegistryStore(binding, { client: client(), keyPrefix: `${ns('glob')}other:` });
    await neighbour.add('n', future(), { familyId: 'x' });
    await wide.add('w', future(), { familyId: 'x' });
    assert.equal(await wide.deleteAll({ familyId: 'x' }), 1);
    assert.equal(await neighbour.has('n'), true);
  });

  test('deleteAll({ familyId }) uses the family index, not a keyspace scan', async () => {
    const store = mkStore('fam-index');
    await store.add('a', future(), { familyId: 'x' });
    await store.add('b', future(), { familyId: 'x' });
    await store.add('c', future(), { familyId: 'y' });
    // Plant an unrelated record under the prefix that looks like family x;
    // an indexed delete must not find it (a scan would).
    await raw.setWithTTL(
      `${ns('fam-index')}planted`,
      JSON.stringify({ expiresAt: future(), metadata: { familyId: 'x' } }),
      600_000,
    );
    assert.equal(await store.deleteAll({ familyId: 'x' }), 2);
    assert.equal(await store.has('planted'), true);
    assert.equal(await store.has('c'), true);
  });

  test('the family index key carries a TTL and extra filter keys still apply', async () => {
    const store = mkStore('fam-ttl');
    await store.add('a', future(), { familyId: 'x', kind: 'refresh' });
    await store.add('b', future(), { familyId: 'x', kind: 'tomb' });
    assert.ok(Number(await raw.pttl(`${ns('fam-ttl')}~fam~x`)) > 500_000);
    assert.equal(await store.deleteAll({ familyId: 'x', kind: 'refresh' }), 1);
    assert.equal(await store.has('b'), true);
  });

  test('a family with no index is not scanned for by default', async () => {
    const store = mkStore('fam-noscan');
    await raw.setWithTTL(
      `${ns('fam-noscan')}old`,
      JSON.stringify({ expiresAt: future(), metadata: { familyId: 'x' } }),
      600_000,
    );
    assert.equal(await store.deleteAll({ familyId: 'x' }), 0);
    assert.equal(await store.has('old'), true);
  });

  test('scanLegacyFamilies finds a family with no index (pre-upgrade records)', async () => {
    const store = createRedisRegistryStore(binding, {
      client: client(),
      keyPrefix: ns('fam-legacy'),
      scanLegacyFamilies: true,
    });
    await raw.setWithTTL(
      `${ns('fam-legacy')}old`,
      JSON.stringify({ expiresAt: future(), metadata: { familyId: 'x' } }),
      600_000,
    );
    assert.equal(await store.deleteAll({ familyId: 'x' }), 1);
    assert.equal(await store.has('old'), false);
  });

  const child = (key, familyId = 'f') => ({
    key,
    expiresAt: future(),
    metadata: { familyId, payload: { roles: [] }, usedAt: null },
  });

  test(
    'rotate stamps the parent and stores the indexed successor in one step',
    { notOnCluster: ROTATION_NOT_ON_CLUSTER },
    async () => {
      const store = mkStore('rot');
      const payload = { roles: [], id: 12345678901234567, ratio: 0.1 };
      await store.add('p', future(), { familyId: 'f', payload, usedAt: null });
      const result = await store.rotate('p', 1000, child('c'), { revokedKey: 'rev:f', successor: 'abc_-1' });
      assert.equal(result.outcome, 'rotated');
      const parent = await store.get('p');
      assert.equal(parent.metadata.usedAt, 1000);
      assert.equal(parent.metadata.successor, 'abc_-1');
      assert.deepEqual(parent.metadata.payload, payload);
      assert.equal((await store.get('c')).metadata.usedAt, null);
      assert.ok(Number(await raw.pttl(`${ns('rot')}c`)) > 500_000);
      assert.deepEqual((await raw.smembers(`${ns('rot')}~fam~f`)).sort(), [`${ns('rot')}c`, `${ns('rot')}p`]);
      assert.equal((await store.markUsed('p', 2)).swapped, false);
    },
  );

  test(
    'rotate changes nothing for a used, revoked or missing parent',
    { notOnCluster: ROTATION_NOT_ON_CLUSTER },
    async () => {
      const store = mkStore('rot-no');
      await store.add('p', future(), { familyId: 'f', payload: {}, usedAt: null });
      await store.markUsed('p', 5);
      assert.equal((await store.rotate('p', 6, child('c1'))).outcome, 'used');
      assert.equal(await store.has('c1'), false);

      await store.add('q', future(), { familyId: 'g', payload: {}, usedAt: null });
      await store.add('rev:g', future(), { revoked: true });
      assert.equal((await store.rotate('q', 6, child('c2', 'g'), { revokedKey: 'rev:g' })).outcome, 'revoked');
      assert.equal(await store.has('c2'), false);
      assert.equal((await store.markUsed('q', 7)).swapped, true);

      assert.equal(await store.rotate('nope', 6, child('c3')), null);
      assert.equal(await store.has('c3'), false);
    },
  );

  test(
    'rotate treats a parent stamped by an earlier version as used',
    { notOnCluster: ROTATION_NOT_ON_CLUSTER },
    async () => {
      const store = mkStore('rot-legacy');
      await raw.setWithTTL(
        `${ns('rot-legacy')}p`,
        JSON.stringify({ expiresAt: future(), metadata: { familyId: 'f', usedAt: 7 } }),
        600_000,
      );
      const result = await store.rotate('p', 9, child('c'));
      assert.equal(result.outcome, 'used');
      assert.equal(result.record.metadata.usedAt, 7);
      assert.equal(await store.has('c'), false);
    },
  );

  test(
    'of concurrent rotations of one parent exactly one stores a successor',
    { notOnCluster: ROTATION_NOT_ON_CLUSTER },
    async () => {
      const store = mkStore('rot-race');
      await store.add('p', future(), { familyId: 'f', payload: {}, usedAt: null });
      const results = await Promise.all([1, 2, 3, 4].map(n => store.rotate('p', n, child(`c${n}`))));
      assert.equal(results.filter(r => r.outcome === 'rotated').length, 1);
      const stored = await Promise.all([1, 2, 3, 4].map(n => store.has(`c${n}`)));
      assert.equal(stored.filter(Boolean).length, 1);
    },
  );
});
