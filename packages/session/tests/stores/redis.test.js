import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { createSessionManager } from '../../src/index.js';

// The shared fake, plus the PUBLISH the store uses for revocation events.
function fakeIoredis() {
  const client = createFakeRedis();
  const published = [];
  client.publish = async (channel, message) => published.push({ channel, message });
  client.__published = published;
  return client;
}

function makeRecord(overrides = {}) {
  const now = Date.now();
  return {
    sid: overrides.sid ?? 's1',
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

test('redisStore: put + get round trip', async () => {
  const store = redisStore(fakeIoredis());
  const rec = makeRecord({ sid: 'a' });
  await store.put(rec);
  const got = await store.get('a');
  assert.equal(got.sid, 'a');
  assert.equal(got.uid, 'u1');
});

test('redisStore: revoke marks the record', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a' }));
  assert.equal(await store.revoke('a', 'logout'), true);
  const got = await store.get('a');
  assert.equal(got.revoked, true);
  assert.equal(got.revokedReason, 'logout');
});

test('redisStore: revokeAllForUser kills every session', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'c', uid: 'u2' }));
  assert.equal(await store.revokeAllForUser('u1'), 2);
  assert.equal((await store.get('a')).revoked, true);
  assert.equal((await store.get('c')).revoked, false);
});

test('redisStore: revokeAllExcept preserves keepSid', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'c', uid: 'u1' }));
  assert.equal(await store.revokeAllExcept('u1', 'b'), 2);
  assert.equal((await store.get('a')).revoked, true);
  assert.equal((await store.get('b')).revoked, false);
  assert.equal((await store.get('c')).revoked, true);
});

test('redisStore: listByUser returns non-revoked newest-first', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'old', uid: 'u1', lastSeenAt: 1000 }));
  await store.put(makeRecord({ sid: 'new', uid: 'u1', lastSeenAt: 5000 }));
  const bad = makeRecord({ sid: 'bad', uid: 'u1' });
  await store.put(bad);
  await store.revoke('bad');
  const list = await store.listByUser('u1');
  assert.deepEqual(
    list.map(r => r.sid),
    ['new', 'old'],
  );
});

test('redisStore: countActive skips revoked', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  const b = makeRecord({ sid: 'b', uid: 'u1' });
  await store.put(b);
  await store.revoke('b');
  assert.equal(await store.countActive('u1'), 1);
});

test('redisStore: publishRevocations emits to channel', async () => {
  const client = fakeIoredis();
  const store = redisStore(client, { publishRevocations: true });
  await store.put(makeRecord({ sid: 'a' }));
  await store.revoke('a', 'logout');
  const published = client.__published;
  assert.equal(published.length, 1);
  const msg = JSON.parse(published[0].message);
  assert.equal(msg.type, 'revoke');
  assert.equal(msg.sid, 'a');
  assert.equal(msg.reason, 'logout');
});

test('redisStore: works with node-redis camelCase methods', async () => {
  const kv = new Map();
  const sets = new Map();
  const client = {
    async get(key) {
      return kv.get(key) ?? null;
    },
    async set(key, value, _opts) {
      kv.set(key, value);
      return 'OK';
    },
    async del(key) {
      return kv.delete(key) ? 1 : 0;
    },
    async sAdd(key, member) {
      let set = sets.get(key);
      if (!set) {
        set = new Set();
        sets.set(key, set);
      }
      set.add(member);
      return 1;
    },
    async sMembers(key) {
      const set = sets.get(key);
      return set ? [...set] : [];
    },
    async sRem(key, member) {
      const set = sets.get(key);
      if (!set) return 0;
      return set.delete(member) ? 1 : 0;
    },
  };
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  assert.equal((await store.get('a')).sid, 'a');
  assert.equal(await store.countActive('u1'), 1);
});

test('redisStore: rejects a client that is missing get/set/del', () => {
  assert.throws(() => redisStore({}));
  assert.throws(() => redisStore({ get: async () => null }));
});

test('redisStore: a concurrent update cannot resurrect a revoked session (tombstone)', async () => {
  const client = fakeIoredis();
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a' }));

  // Simulate the lost-update race: worker A reads the record (pre-revoke
  // copy), worker B revokes, worker A writes its patch back. Under the
  // old field-based revocation this un-revoked the session.
  const staleCopy = await store.get('a'); // worker A's read
  await store.revoke('a', 'stolen'); // worker B revokes
  // Worker A's touch lands last, carrying revoked: false.
  await client.set(`sess:a`, JSON.stringify({ ...staleCopy, lastSeenAt: Date.now() }), 'PX', 60_000);

  const got = await store.get('a');
  assert.equal(got.revoked, true, 'tombstone must keep the session revoked');
  assert.equal(got.revokedReason, 'stolen');
});

test('redisStore: update() does not clear a tombstoned revocation', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a' }));
  await store.revoke('a', 'logout');
  await store.update('a', { lastSeenAt: Date.now() });
  const got = await store.get('a');
  assert.equal(got.revoked, true);
});

test('redisStore: tombstoned sessions stay out of listByUser/countActive', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  await store.revoke('a');
  assert.deepEqual(
    (await store.listByUser('u1')).map(r => r.sid),
    ['b'],
  );
  assert.equal(await store.countActive('u1'), 1);
});

test('redisStore: works with an MGET-capable client', async () => {
  const base = fakeIoredis();
  let mgetCalls = 0;
  const client = {
    ...base,
    async mget(...keys) {
      mgetCalls++;
      return Promise.all(keys.map(k => base.get(k)));
    },
  };
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'b', uid: 'u1' }));
  const list = await store.listByUser('u1');
  assert.equal(list.length, 2);
  assert.ok(mgetCalls > 0, 'listByUser should batch reads through MGET');
});

test('redisStore: update with the current record skips the re-read', async () => {
  const client = fakeIoredis();
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a' }));
  const current = await store.get('a');
  let reads = 0;
  for (const name of ['get', 'mget']) {
    const original = client[name];
    if (original) {
      client[name] = (...args) => {
        reads++;
        return original.apply(client, args);
      };
    }
  }
  const seen = current.lastSeenAt + 1000;
  const next = await store.update('a', { lastSeenAt: seen }, current);
  assert.equal(next.lastSeenAt, seen);
  assert.equal(reads, 0);
  assert.equal((await store.get('a')).lastSeenAt, seen);
});

test('redisStore: a rolling touch from a stale read does not undo a concurrent change', async () => {
  const client = fakeIoredis();
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a', claims: { role: 'admin' } }));
  // Worker A reads the record to verify a request...
  const staleRead = await store.get('a');
  // ...worker B demotes the user and stamps a fresh-auth...
  await store.update('a', { claims: { role: 'user' } });
  await store.update('a', { freshAt: staleRead.lastSeenAt + 1 });
  // ...and worker A's rolling touch lands with the copy it read.
  await store.update('a', { lastSeenAt: staleRead.lastSeenAt + 5000 }, staleRead);
  const after = await store.get('a');
  assert.deepEqual(after.claims, { role: 'user' });
  assert.equal(after.freshAt, staleRead.lastSeenAt + 1);
  assert.equal(after.lastSeenAt, staleRead.lastSeenAt + 5000);
  // The touch key expires with the session.
  assert.ok(client.expiry.get('sess:seen:a') > Date.now());
});

test('redisStore: consume claims a session exactly once', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a' }));
  const results = await Promise.all([store.consume('a', 'rotated'), store.consume('a', 'rotated')]);
  assert.deepEqual(results.sort(), [false, true]);
  const got = await store.get('a');
  assert.equal(got.revoked, true);
  assert.equal(got.revokedReason, 'rotated');
});

test('redisStore: consume refuses a missing or already revoked session', async () => {
  const store = redisStore(fakeIoredis());
  assert.equal(await store.consume('nope'), false);
  await store.put(makeRecord({ sid: 'a' }));
  await store.revoke('a');
  assert.equal(await store.consume('a'), false);
});

test('rotate: two managers rotating one token against one Redis fork no session', async () => {
  const client = fakeIoredis();
  const secret = 'thirty-two-byte-secret-for-session-tests';
  const make = () => createSessionManager({ secret, ttl: '7d', idleTtl: '30m', store: redisStore(client) });
  const a = make();
  const b = make();
  const first = await a.issue({ userId: 'carol' });
  const req = () => ({ headers: { cookie: `__Host-sid=${encodeURIComponent(first.token)}` } });
  const settled = await Promise.allSettled([a.rotate(req()), b.rotate(req())]);
  assert.deepEqual(settled.map(r => r.status).sort(), ['fulfilled', 'rejected']);
  assert.equal(await a.store.countActive('carol'), 1);
});

test('redisStore: countActive works when destructured from the store', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 's1', uid: 'u1' }));
  const { countActive } = store;
  assert.equal(await countActive('u1'), 1);
});

test('redisStore: a sid re-put under another user leaves the old index', async () => {
  const store = redisStore(fakeIoredis());
  await store.put(makeRecord({ sid: 'a', uid: 'u1' }));
  await store.put(makeRecord({ sid: 'a', uid: 'u2' }));
  assert.deepEqual(await store.listByUser('u1'), []);
  assert.equal(await store.revokeAllForUser('u1'), 0);
  assert.equal((await store.get('a')).revoked, false);
  assert.equal(await store.countActive('u2'), 1);
});

test('redisStore: an unreadable tombstone still revokes the session', async () => {
  const client = fakeIoredis();
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a' }));
  await client.set('sess:rev:a', '{broken', 'PX', 60_000);
  assert.equal((await store.get('a')).revoked, true);
  assert.equal(await store.countActive('u1'), 0);
});

function countingClient() {
  const client = fakeIoredis();
  const calls = { smembers: 0, scard: 0 };
  const smembers = client.smembers.bind(client);
  client.smembers = key => (calls.smembers++, smembers(key));
  client.scard = async key => (calls.scard++, (await smembers(key)).length);
  return { client, calls };
}

// Each index read also reads the set of the layout before the store-kind
// namespace (sent in parallel), so entries written before the upgrade stay
// reachable: one SCARD / SMEMBERS per set.
test('redisStore: countActive under a limit hint costs one SCARD per index set', async () => {
  const { client, calls } = countingClient();
  const store = redisStore(client);
  await store.put(makeRecord({ sid: 'a' }));
  await store.put(makeRecord({ sid: 'b' }));
  assert.equal(await store.countActive('u1', { limit: 5 }), 2);
  assert.deepEqual(calls, { smembers: 0, scard: 2 });
});

test('redisStore: listByUser prunes revoked sids, so the next limit count is cheap and exact', async () => {
  const { client, calls } = countingClient();
  const store = redisStore(client);
  for (const sid of ['a', 'b', 'c']) {
    await store.put(makeRecord({ sid }));
  }
  await store.revoke('a');
  await store.revoke('b');
  // Under a hint the index size answers, revoked entries included.
  assert.equal(await store.countActive('u1', { limit: 2 }), 3);
  assert.equal(calls.smembers, 0);
  assert.equal((await store.listByUser('u1')).length, 1);
  assert.equal(calls.smembers, 2);
  assert.equal(await store.countActive('u1', { limit: 2 }), 1);
  // Without a hint the count is exact.
  assert.equal(await store.countActive('u1'), 1);
});

test('issue at concurrentLimit reads the user index once and evicts every session past it', async () => {
  const { client, calls } = countingClient();
  const store = redisStore(client);
  const sessions = createSessionManager({
    secret: 'thirty-two-byte-secret-for-session-tests',
    ttl: '7d',
    idleTtl: '30m',
    store,
  });
  for (let i = 0; i < 4; i++) {
    await sessions.issue({ userId: 'dana', now: Date.now() + i });
  }
  // A lower limit after a deploy: the user is two over it.
  const limited = createSessionManager({
    secret: 'thirty-two-byte-secret-for-session-tests',
    ttl: '7d',
    idleTtl: '30m',
    concurrentLimit: 2,
    store,
  });
  calls.smembers = 0;
  const kept = await limited.issue({ userId: 'dana' });
  // One read of the index: two SMEMBERS (current and legacy sets), not one per eviction.
  assert.equal(calls.smembers, 2);
  const live = await limited.listActive('dana');
  assert.equal(live.length, 2);
  assert.ok(live.some(s => s.id === kept.session.id));
});

test('rotate and issue keep concurrentLimit with a Redis store that answers from SCARD', async () => {
  const { client } = countingClient();
  const sessions = createSessionManager({
    secret: 'thirty-two-byte-secret-for-session-tests',
    ttl: '7d',
    idleTtl: '30m',
    concurrentLimit: 2,
    store: redisStore(client),
  });
  for (let i = 0; i < 4; i++) {
    await sessions.issue({ userId: 'dana' });
  }
  assert.equal((await sessions.listActive('dana')).length, 2);
});

test('redisStore: dialect names the driver behind a wrapper that hides it', async () => {
  const seen = [];
  const inner = createFakeRedis({
    dialect: 'ioredis',
    eval: ({ script, keys, args, client }) => {
      seen.push(keys);
      if (script.includes('~= ARGV[1]')) {
        if (client.kv.get(keys[0]) !== args[0]) return 0;
        client.kv.set(keys[0], args[1]);
        return 1;
      }
      return 1;
    },
  });
  // A metrics wrapper: forwards the commands, hides `status` and the class.
  const wrapper = {};
  for (const name of ['get', 'set', 'del', 'mget', 'sadd', 'srem', 'smembers', 'scard', 'eval']) {
    wrapper[name] = (...args) => inner[name](...args);
  }
  const store = redisStore(wrapper, { dialect: 'ioredis' });
  await store.put(makeRecord({ sid: 'a' }));
  const next = await store.update('a', { claims: { role: 'user' } });
  assert.deepEqual(next.claims, { role: 'user' });
  assert.deepEqual((await store.get('a')).claims, { role: 'user' });
  assert.ok(seen.every(keys => Array.isArray(keys) && keys.every(k => typeof k === 'string')));
  assert.throws(() => redisStore(wrapper, { dialect: 'upstash' }), /dialect/);
});
