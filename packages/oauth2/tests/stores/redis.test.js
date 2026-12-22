// Redis-backed AS stores against an in-memory fake of the client contract
// (audit §4.2). The live-Redis pass is in redis.integration.test.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  createRedisAuthCodeStore,
  createRedisRefreshStore,
  createRedisParStore,
  createRedisDeviceStore,
  createRedisRevocationStore,
} from '../../src/server/index.js';

/** A minimal in-memory stand-in for ioredis / node-redis. */
function fakeClient() {
  const kv = new Map();
  const ttl = new Map();
  const sets = new Map();
  const live = k => {
    const t = ttl.get(k);
    if (t !== undefined && t <= Date.now()) {
      kv.delete(k);
      ttl.delete(k);
    }
    return kv.has(k);
  };
  return {
    async get(k) {
      return live(k) ? kv.get(k) : null;
    },
    // Mirrors real SET semantics for both driver call forms: NX refuses an
    // existing key, PX sets an expiry, KEEPTTL keeps it, anything else
    // clears it.
    async set(k, v, ...rest) {
      const nx = rest.includes('NX') || rest[0]?.NX === true;
      if (nx && live(k)) {
        return null;
      }
      kv.set(k, v);
      const opts = typeof rest[0] === 'object' && rest[0] !== null ? rest[0] : null;
      const ix = rest.indexOf('PX');
      if (ix !== -1) ttl.set(k, Date.now() + Number(rest[ix + 1]));
      else if (opts?.PX !== undefined) ttl.set(k, Date.now() + Number(opts.PX));
      else if (!rest.includes('KEEPTTL') && !opts?.KEEPTTL) ttl.delete(k);
      return 'OK';
    },
    async getdel(k) {
      const v = live(k) ? kv.get(k) : null;
      kv.delete(k);
      ttl.delete(k);
      return v;
    },
    _ttl: ttl,
    async del(k) {
      kv.delete(k);
      ttl.delete(k);
    },
    async mget(...keys) {
      return keys.map(k => (live(k) ? kv.get(k) : null));
    },
    async sadd(k, v) {
      let s = sets.get(k);
      if (!s) sets.set(k, (s = new Set()));
      s.add(v);
    },
    async srem(k, v) {
      sets.get(k)?.delete(v);
    },
    async smembers(k) {
      return [...(sets.get(k) ?? [])];
    },
  };
}

test('redis auth-code store: save then single-use consume', async () => {
  const store = createRedisAuthCodeStore(fakeClient());
  await store.save('code-1', { clientId: 'app', scope: ['read'] }, 60_000);
  const first = await store.consume('code-1');
  assert.equal(first.clientId, 'app');
  assert.equal(await store.consume('code-1'), undefined); // burned
});

test('redis auth-code store: redeem keeps the record, first caller wins, replay sees it', async () => {
  const store = createRedisAuthCodeStore(fakeClient());
  await store.save('code-2', { clientId: 'app', familyId: 'fam-1' }, 60_000);
  const first = await store.redeem('code-2');
  assert.equal(first.replayed, false);
  const second = await store.redeem('code-2');
  assert.equal(second.replayed, true);
  assert.equal(second.record.familyId, 'fam-1');
  assert.equal(await store.redeem('missing'), undefined);
});

test('redis revocation store: revoke then isRevoked, unknown key is not revoked', async () => {
  const store = createRedisRevocationStore(fakeClient());
  assert.equal(await store.isRevoked('jti:a'), false);
  await store.revoke('jti:a', 60_000);
  assert.equal(await store.isRevoked('jti:a'), true);
  assert.equal(await store.isRevoked('jti:b'), false);
});

test('redis PAR store: pushed params round-trip once', async () => {
  const store = createRedisParStore(fakeClient());
  await store.save('urn:req:1', { client_id: 'app' }, 90_000);
  assert.deepEqual(await store.consume('urn:req:1'), { client_id: 'app' });
  assert.equal(await store.consume('urn:req:1'), undefined);
});

test('redis refresh store: rotate marks used and revokeFamily burns the family', async () => {
  const store = createRedisRefreshStore(fakeClient());
  const base = { familyId: 'f1', clientId: 'app', scope: ['read'], expiresAt: Date.now() + 60_000 };
  await store.save({ ...base, token: 't1' });
  await store.rotate('t1', { ...base, token: 't2' });
  assert.equal((await store.get('t1')).used, true);
  assert.equal((await store.get('t2')).used, undefined);

  await store.revokeFamily('f1');
  assert.equal((await store.get('t2')).revoked, true);
});

test('redis refresh store: rotation keeps both tokens on a TTL', async () => {
  const client = fakeClient();
  const store = createRedisRefreshStore(client, { keyPrefix: 't:' });
  const expiresAt = Date.now() + 60_000;
  await store.save({ token: 'r1', familyId: 'f', clientId: 'app', scope: [], expiresAt });
  await store.rotate('r1', { token: 'r2', familyId: 'f', clientId: 'app', scope: [], expiresAt });
  assert.ok(client._ttl.has('t:refresh:r1'), 'rotated-away token lost its TTL');
  assert.ok(client._ttl.has('t:refresh:r2'), 'successor stored without a TTL');
});

test('redis refresh store: an expired record reads as absent', async () => {
  const store = createRedisRefreshStore(fakeClient());
  await store.save({ token: 't1', familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() - 1 });
  assert.equal(await store.get('t1'), null);
});

test('redis device store: device/user code lookup and redemption cleans the reverse index', async () => {
  const client = fakeClient();
  const store = createRedisDeviceStore(client);
  await store.save({ deviceCode: 'd1', userCode: 'ABCD-EFGH', clientId: 'app', scope: [], status: 'pending' }, 600_000);
  assert.equal((await store.getByUserCode('ABCD-EFGH')).deviceCode, 'd1');

  await store.update('d1', { status: 'approved', subject: 'user-1' });
  assert.equal((await store.getByDeviceCode('d1')).subject, 'user-1');

  await store.update('d1', { status: 'redeemed' });
  assert.equal(await store.getByUserCode('ABCD-EFGH'), undefined); // reverse index freed
});

test('redis stores fail closed when the client has neither GETDEL nor EVAL', () => {
  const client = fakeClient();
  delete client.getdel;
  assert.throws(() => createRedisAuthCodeStore(client), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => createRedisParStore(client), { code: 'INVALID_ARGUMENT' });
});

test('redis single-use consume uses a Lua GETDEL when the client only has EVAL', async () => {
  const client = fakeClient();
  // Redis runs a Lua script atomically; the fake's getdel body is synchronous, so it stands in.
  const atomicGetDel = client.getdel;
  delete client.getdel;
  client.eval = async (_script, ...rest) => atomicGetDel(typeof rest[0] === 'number' ? rest[1] : rest[0].keys[0]);
  const store = createRedisAuthCodeStore(client);
  await store.save('c1', { clientId: 'x' }, 60_000);
  const [a, b] = await Promise.all([store.consume('c1'), store.consume('c1')]);
  assert.equal([a, b].filter(Boolean).length, 1, 'exactly one redemption');
});

test('redis device store: a poll write cannot clobber a concurrent approval', async () => {
  const store = createRedisDeviceStore(fakeClient());
  const rec = { deviceCode: 'd1', userCode: 'u1', clientId: 'c', scope: [], status: 'pending' };
  await store.save(rec, 60_000);
  await Promise.all([
    store.update('d1', { lastPolledAt: 111 }),
    store.update('d1', { status: 'approved', subject: 'alice' }),
    store.update('d1', { lastPolledAt: 222 }),
  ]);
  const got = await store.getByDeviceCode('d1');
  assert.equal(got.status, 'approved');
  assert.equal(got.subject, 'alice');
  assert.ok(got.lastPolledAt);
});

test('redis device store: a denied grant cannot be approved afterwards', async () => {
  const store = createRedisDeviceStore(fakeClient());
  await store.save({ deviceCode: 'd2', userCode: 'u2', clientId: 'c', scope: [], status: 'pending' }, 60_000);
  await store.update('d2', { status: 'denied' });
  await store.update('d2', { status: 'approved', subject: 'mallory' });
  assert.equal((await store.getByDeviceCode('d2')).status, 'denied');
});

test('redis device store: delete removes the record, polled marker and user_code index', async () => {
  const store = createRedisDeviceStore(fakeClient());
  await store.save({ deviceCode: 'd1', userCode: 'ABCD-EFGH', clientId: 'c', scope: [], status: 'approved' }, 60_000);
  await store.update('d1', { lastPolledAt: 5 });
  await store.delete('d1');
  assert.equal(await store.getByDeviceCode('d1'), undefined);
  assert.equal(await store.getByUserCode('ABCD-EFGH'), undefined);
});

test('redis stores refuse a missing or non-Redis client when built, not on first use', () => {
  const builders = [
    createRedisAuthCodeStore,
    createRedisParStore,
    createRedisDeviceStore,
    createRedisRevocationStore,
    createRedisRefreshStore,
  ];
  for (const build of builders) {
    for (const client of [undefined, null, 'redis://localhost', {}]) {
      assert.throws(() => build(client), { code: 'INVALID_ARGUMENT' }, `${build.name} ${JSON.stringify(client)}`);
    }
  }
});

test('redis refresh store: rotating an unknown token resolves false, like the memory store', async () => {
  const store = createRedisRefreshStore(fakeClient());
  const next = { token: 't2', familyId: 'f1', clientId: 'app', scope: [], expiresAt: Date.now() + 60_000 };
  assert.equal(await store.rotate('missing', next), false);
  assert.equal(await store.get('t2'), null);
});
