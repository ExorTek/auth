/**
 * Live-Redis integration for the shared record store, run against both
 * supported clients. Skipped unless REDIS_URL is set.
 *
 *   docker run --rm -d --name auth-redis -p 6379:6379 redis:8.4.0-alpine
 *   REDIS_URL=redis://localhost:6379 node --test \
 *     packages/shared/tests/record-store.redis.integration.test.js
 */

import assert from 'node:assert/strict';

import { forEachRedisDriver } from '../test-helpers/redis-drivers.js';
import { createRedisRecordStore } from '../src/record-store.js';
import { createRedisHelpers } from '../src/redis-helpers.js';

forEachRedisDriver('record store over redis', ({ test, client, ns, raw }) => {
  // The two shapes that collided: a session store and an API-key store.
  const sessions = prefix =>
    createRedisRecordStore(client(), {
      kind: 'sess',
      idField: 'sid',
      indexField: 'uid',
      keyPrefix: prefix,
      tombstones: true,
    });
  const apikeys = prefix =>
    createRedisRecordStore(client(), {
      kind: 'apikey',
      idField: 'id',
      indexField: 'userId',
      keyPrefix: prefix,
      tombstones: true,
    });

  test('two stores that share a keyPrefix keep separate per-user indexes', async () => {
    const prefix = ns('shared');
    const s = sessions(prefix);
    const k = apikeys(prefix);
    await s.put({ sid: 'sess-A', uid: 'user-1' });
    await s.put({ sid: 'sess-B', uid: 'user-1' });
    await k.put({ id: 'key-1', userId: 'user-1' });
    await k.put({ id: 'key-2', userId: 'user-1' });

    assert.deepEqual((await s.listByIndex('user-1')).map(r => r.sid).sort(), ['sess-A', 'sess-B']);
    assert.deepEqual((await k.listByIndex('user-1')).map(r => r.id).sort(), ['key-1', 'key-2']);
    // Listing one store prunes nothing of the other.
    assert.deepEqual((await s.listByIndex('user-1')).map(r => r.sid).sort(), ['sess-A', 'sess-B']);
    assert.equal((await k.fetchIndexRecords('user-1')).filter(([, r]) => r).length, 2);
  });

  test('entries in the index written before the kind namespace stay reachable and are not pruned', async () => {
    const prefix = ns('legacy');
    const s = sessions(prefix);
    const k = apikeys(prefix);
    // The layout of an earlier version: one `<prefix>u:<value>` set for both.
    await raw.setWithTTL(`${prefix}sess-A`, JSON.stringify({ sid: 'sess-A', uid: 'user-1' }), 600_000);
    await raw.setWithTTL(`${prefix}key-1`, JSON.stringify({ id: 'key-1', userId: 'user-1' }), 600_000);
    await raw.sadd(`${prefix}u:user-1`, 'sess-A', 'key-1');

    assert.deepEqual(
      (await s.listByIndex('user-1')).map(r => r.sid),
      ['sess-A'],
    );
    assert.deepEqual(
      (await k.listByIndex('user-1')).map(r => r.id),
      ['key-1'],
    );
    assert.deepEqual((await raw.smembers(`${prefix}u:user-1`)).sort(), ['key-1', 'sess-A']);
  });

  test('update keeps the expiry of a TTL record, or sets the one it is given', async () => {
    const prefix = ns('upd-ttl');
    const store = createRedisRecordStore(client(), {
      kind: 't',
      idField: 'id',
      indexField: 'owner',
      keyPrefix: prefix,
      ttl: true,
    });
    await store.put({ id: 'a', owner: 'u', n: 1 }, 600_000);
    await store.update('a', { n: 2 });
    assert.ok(Number(await raw.pttl(`${prefix}a`)) > 500_000);
    await store.update('a', { n: 3 }, 30_000);
    const pttl = Number(await raw.pttl(`${prefix}a`));
    assert.ok(pttl > 0 && pttl <= 30_000, String(pttl));
    assert.equal((await store.getById('a')).n, 3);
  });

  test('update of a missing record returns null', async () => {
    const store = createRedisRecordStore(client(), {
      kind: 't',
      idField: 'id',
      indexField: 'owner',
      keyPrefix: ns('upd-none'),
    });
    assert.equal(await store.update('nope', { n: 1 }), null);
  });

  // `SET … KEEPTTL` on a key that is gone creates it with no expiry: a
  // record that expired between the read and the write came back forever.
  test('setKeepTTL never recreates a missing key', async () => {
    const helpers = createRedisHelpers(client());
    const key = `${ns('keepttl')}k`;
    assert.equal(await helpers.setKeepTTL(key, 'v'), false);
    assert.equal(Number(await raw.exists(key)), 0);
    await raw.setWithTTL(key, 'a', 60_000);
    assert.equal(await helpers.setKeepTTL(key, 'b'), true);
    assert.equal(await raw.get(key), 'b');
    assert.ok(Number(await raw.pttl(key)) > 0);
  });

  test('an update of a record that expired after the read returns null and writes nothing', async () => {
    const prefix = ns('upd-gone');
    const store = createRedisRecordStore(client(), {
      kind: 't',
      idField: 'id',
      indexField: 'owner',
      keyPrefix: prefix,
      ttl: true,
    });
    // The caller read the record; its key expires before the write.
    const current = { id: 'a', owner: 'u', n: 1 };
    assert.equal(await store.update('a', { n: 2 }, undefined, current), null);
    assert.equal(Number(await raw.exists(`${prefix}a`)), 0);
  });
});
