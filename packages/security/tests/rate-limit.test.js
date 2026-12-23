import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rateLimit } from '../src/index.js';
import { parseDuration } from '../src/rate-limit/duration.js';
import { SecurityError } from '../src/index.js';
import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';

test('parseDuration accepts numbers as ms', () => {
  assert.equal(parseDuration(1000), 1000);
  assert.equal(parseDuration(1), 1);
});

test('parseDuration accepts duration strings', () => {
  assert.equal(parseDuration('500ms'), 500);
  assert.equal(parseDuration('30s'), 30_000);
  assert.equal(parseDuration('15m'), 15 * 60_000);
  assert.equal(parseDuration('1h'), 60 * 60_000);
  assert.equal(parseDuration('7d'), 7 * 24 * 60 * 60_000);
  assert.equal(parseDuration('2w'), 2 * 7 * 24 * 60 * 60_000);
});

test('parseDuration is case-insensitive', () => {
  assert.equal(parseDuration('30S'), 30_000);
  assert.equal(parseDuration('1H'), 3_600_000);
});

test('parseDuration rejects zero, negative, non-integer numbers', () => {
  assert.throws(() => parseDuration(0), SecurityError);
  assert.throws(() => parseDuration(-1), SecurityError);
  assert.throws(() => parseDuration(1.5), SecurityError);
  assert.throws(() => parseDuration(NaN), SecurityError);
});

test('parseDuration rejects malformed strings', () => {
  assert.throws(() => parseDuration(''), SecurityError);
  assert.throws(() => parseDuration('nonsense'), SecurityError);
  assert.throws(() => parseDuration('10x'), SecurityError);
  assert.throws(() => parseDuration('m'), SecurityError);
});

test('parseDuration includes field name in error', () => {
  try {
    parseDuration('bad', 'refillRate');
    assert.fail('should throw');
  } catch (err) {
    assert.ok(err.message.includes('refillRate'));
  }
});

test('memoryStore: incr increments and returns count/expiresAt', async () => {
  const store = rateLimit.stores.memory();
  const a = await store.incr('k', 1000);
  const b = await store.incr('k', 1000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
  assert.ok(a.expiresAt > Date.now());
  store._stop();
});

test('memoryStore: get returns null for missing keys', async () => {
  const store = rateLimit.stores.memory();
  assert.equal(await store.get('missing'), null);
  store._stop();
});

test('memoryStore: expired entries are removed lazily', async () => {
  const store = rateLimit.stores.memory();
  await store.incr('k', 10);
  await new Promise(r => setTimeout(r, 20));
  assert.equal(await store.get('k'), null);
  store._stop();
});

test('memoryStore: read is non-mutating alias of get', async () => {
  const store = rateLimit.stores.memory();
  await store.incr('k', 1000);
  const a = await store.read('k');
  const b = await store.read('k');
  assert.equal(a.count, 1);
  assert.equal(b.count, 1);
  store._stop();
});

test('memoryStore: LRU evicts oldest when full', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 3 });
  await store.incr('a', 60_000);
  await store.incr('b', 60_000);
  await store.incr('c', 60_000);
  await store.incr('d', 60_000);
  assert.equal(await store.read('a'), null);
  assert.ok(await store.read('d'));
  store._stop();
});

test('memoryStore: access refreshes LRU position — hot key survives eviction', async () => {
  // Insertion order: a, b, c. Touch `a` (making b the LRU), then insert d.
  // With insertion-order eviction, `a` would be dropped. True LRU drops `b`.
  const store = rateLimit.stores.memory({ maxKeys: 3 });
  await store.incr('a', 60_000);
  await store.incr('b', 60_000);
  await store.incr('c', 60_000);
  await store.incr('a', 60_000); // touch — refreshes LRU
  await store.incr('d', 60_000); // cap hit; evicts LRU

  assert.ok(await store.read('a'), 'hot key `a` must survive eviction');
  assert.equal(await store.read('b'), null, 'least-recently-used `b` must be evicted');
  assert.ok(await store.read('c'));
  assert.ok(await store.read('d'));
  store._stop();
});

test('memoryStore: read() does NOT refresh LRU position', async () => {
  // If read touched LRU, `a` would survive. It must not.
  const store = rateLimit.stores.memory({ maxKeys: 3 });
  await store.incr('a', 60_000);
  await store.incr('b', 60_000);
  await store.incr('c', 60_000);
  await store.read('a'); // introspection — must not shift order
  await store.incr('d', 60_000);
  assert.equal(await store.read('a'), null, 'read must not keep `a` alive');
  store._stop();
});

test('memoryStore: get() refreshes LRU position', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 3 });
  await store.incr('a', 60_000);
  await store.incr('b', 60_000);
  await store.incr('c', 60_000);
  await store.get('a'); // activity — should refresh
  await store.incr('d', 60_000);
  assert.ok(await store.read('a'), '`a` must survive because get() refreshed it');
  assert.equal(await store.read('b'), null);
  store._stop();
});

test('memoryStore: set() overwrite refreshes LRU position', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 3 });
  await store.incr('a', 60_000);
  await store.incr('b', 60_000);
  await store.incr('c', 60_000);
  await store.set('a', 5, 60_000); // overwrite — moves to newest
  await store.incr('d', 60_000);
  const a = await store.read('a');
  assert.ok(a, '`a` must survive because set() moved it to newest');
  assert.equal(a.count, 5);
  assert.equal(await store.read('b'), null);
  store._stop();
});

test('memoryStore: reset clears a key', async () => {
  const store = rateLimit.stores.memory();
  await store.incr('k', 60_000);
  await store.reset('k');
  assert.equal(await store.get('k'), null);
  store._stop();
});

test('memoryStore: rejects invalid maxKeys/sweepMs', () => {
  assert.throws(() => rateLimit.stores.memory({ maxKeys: 0 }), { code: 'INVALID_ARGUMENT' });
  assert.throws(() => rateLimit.stores.memory({ sweepMs: 100 }), { code: 'INVALID_ARGUMENT' });
});

test('customStore: validates required methods', () => {
  assert.throws(() => rateLimit.stores.custom(null), SecurityError);
  assert.throws(() => rateLimit.stores.custom({}), SecurityError);
  assert.throws(() => rateLimit.stores.custom({ get: () => {}, incr: () => {}, set: () => {} }), SecurityError);
});

test('customStore: forwards the incr limit hint and the compareAndSet protect hint', async () => {
  const seen = {};
  const store = rateLimit.stores.custom({
    get: () => null,
    incr: (_key, _ttlMs, hint) => {
      seen.incr = hint;
      return { count: 1, expiresAt: Date.now() + 1000 };
    },
    set: () => {},
    delete: () => {},
    compareAndSet: (_key, _expected, _value, _ttlMs, hint) => {
      seen.compareAndSet = hint;
      return true;
    },
  });
  await store.incr('k', 1000, { limit: 5 });
  await store.compareAndSet('k', null, 'v', 1000, { protect: true });
  assert.deepEqual(seen, { incr: { limit: 5 }, compareAndSet: { protect: true } });
});

test('customStore: read falls back to get when omitted', async () => {
  let getCalls = 0;
  const store = rateLimit.stores.custom({
    get: () => {
      getCalls += 1;
      return null;
    },
    incr: () => ({ count: 1, expiresAt: Date.now() + 1000 }),
    set: () => {},
    delete: () => {},
  });
  await store.read('k');
  assert.equal(getCalls, 1);
});

test('customStore: reset falls back to delete when omitted', async () => {
  let deleteCalls = 0;
  const store = rateLimit.stores.custom({
    get: () => null,
    incr: () => ({ count: 1, expiresAt: Date.now() + 1000 }),
    set: () => {},
    delete: () => {
      deleteCalls += 1;
    },
  });
  await store.reset('k');
  assert.equal(deleteCalls, 1);
});

test('fixed: allows up to limit, then denies', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.fixed({ requests: 3, window: '1m', store });
  const r1 = await limiter.check({ key: 'ip:1' });
  const r2 = await limiter.check({ key: 'ip:1' });
  const r3 = await limiter.check({ key: 'ip:1' });
  const r4 = await limiter.check({ key: 'ip:1' });
  assert.equal(r1.allowed, true);
  assert.equal(r1.remaining, 2);
  assert.equal(r2.allowed, true);
  assert.equal(r2.remaining, 1);
  assert.equal(r3.allowed, true);
  assert.equal(r3.remaining, 0);
  assert.equal(r4.allowed, false);
  assert.ok(r4.retryAfter >= 1);
  store._stop();
});

test('fixed: isolates by key', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  const a = await limiter.check({ key: 'a' });
  const b = await limiter.check({ key: 'b' });
  assert.equal(a.allowed, true);
  assert.equal(b.allowed, true);
  store._stop();
});

test('fixed: reset is a Date in the future', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  const r = await limiter.check({ key: 'k' });
  assert.ok(r.reset instanceof Date);
  assert.ok(r.reset.getTime() > Date.now());
  store._stop();
});

test('fixed: rejects missing key', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.fixed({ requests: 1, window: '1m', store });
  await assert.rejects(() => limiter.check({}), SecurityError);
  await assert.rejects(() => limiter.check({ key: '' }), SecurityError);
  store._stop();
});

test('sliding: allows up to limit, then denies', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.sliding({ requests: 3, window: '1m', store });
  const r1 = await limiter.check({ key: 'k' });
  const r2 = await limiter.check({ key: 'k' });
  const r3 = await limiter.check({ key: 'k' });
  const r4 = await limiter.check({ key: 'k' });
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.ok(r2.remaining < r1.remaining);
  assert.equal(r3.allowed, true);
  assert.equal(r4.allowed, false);
  store._stop();
});

test('sliding: rolls back counter on denial so remaining stays consistent', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.sliding({ requests: 2, window: '1m', store });
  await limiter.check({ key: 'k' });
  await limiter.check({ key: 'k' });
  const denied = await limiter.check({ key: 'k' });
  const denied2 = await limiter.check({ key: 'k' });
  assert.equal(denied.allowed, false);
  assert.equal(denied2.allowed, false);
  store._stop();
});

test('tokenBucket: allows burst up to capacity', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.tokenBucket({ capacity: 5, refillRate: 1, store });
  const results = [];
  for (let i = 0; i < 6; i++) {
    results.push(await limiter.check({ key: 'k' }));
  }
  const allowed = results.filter(r => r.allowed).length;
  const denied = results.filter(r => !r.allowed).length;
  assert.equal(allowed, 5);
  assert.equal(denied, 1);
  store._stop();
});

test('tokenBucket: refills tokens over time', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.tokenBucket({ capacity: 2, refillRate: 100, store });
  await limiter.check({ key: 'k' });
  await limiter.check({ key: 'k' });
  const denied = await limiter.check({ key: 'k' });
  assert.equal(denied.allowed, false);
  await new Promise(r => setTimeout(r, 50));
  const allowed = await limiter.check({ key: 'k' });
  assert.equal(allowed.allowed, true);
  store._stop();
});

test('tokenBucket: retryAfter reflects deficit', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.tokenBucket({ capacity: 1, refillRate: 1, store });
  await limiter.check({ key: 'k' });
  const denied = await limiter.check({ key: 'k' });
  assert.equal(denied.allowed, false);
  assert.ok(denied.retryAfter >= 1);
  store._stop();
});

test('leakyBucket: rejects when full', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.leakyBucket({ capacity: 3, leakRate: 1, store });
  const r1 = await limiter.check({ key: 'k' });
  const r2 = await limiter.check({ key: 'k' });
  const r3 = await limiter.check({ key: 'k' });
  const r4 = await limiter.check({ key: 'k' });
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.equal(r3.allowed, true);
  assert.equal(r4.allowed, false);
  assert.equal(r4.remaining, 0);
  store._stop();
});

test('leakyBucket: drains over time', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.leakyBucket({ capacity: 2, leakRate: 100, store });
  await limiter.check({ key: 'k' });
  await limiter.check({ key: 'k' });
  const denied = await limiter.check({ key: 'k' });
  assert.equal(denied.allowed, false);
  await new Promise(r => setTimeout(r, 30));
  const allowed = await limiter.check({ key: 'k' });
  assert.equal(allowed.allowed, true);
  store._stop();
});

test('multi: denies when any inner limiter denies', async () => {
  const store = rateLimit.stores.memory();
  const perMin = rateLimit.fixed({ requests: 10, window: '1m', store });
  const perSec = rateLimit.fixed({ requests: 1, window: '1s', store });
  const combined = rateLimit.multi({ limiters: [perMin, perSec] });

  const r1 = await combined.check({ key: 'k' });
  const r2 = await combined.check({ key: 'k' });
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, false);
  store._stop();
});

test('multi: allows when all inner limiters allow', async () => {
  const store = rateLimit.stores.memory();
  const a = rateLimit.fixed({ requests: 10, window: '1m', store });
  const b = rateLimit.fixed({ requests: 10, window: '1h', store });
  const combined = rateLimit.multi({ limiters: [a, b] });
  const r = await combined.check({ key: 'k' });
  assert.equal(r.allowed, true);
  store._stop();
});

test('multi: uses max retryAfter across deniers', async () => {
  const denyShort = {
    async check() {
      return { allowed: false, remaining: 0, reset: null, retryAfter: 2 };
    },
  };
  const denyLong = {
    async check() {
      return { allowed: false, remaining: 0, reset: null, retryAfter: 60 };
    },
  };
  const combined = rateLimit.multi({ limiters: [denyShort, denyLong] });
  const r = await combined.check({ key: 'k' });
  assert.equal(r.allowed, false);
  assert.equal(r.retryAfter, 60);
});

test('multi: rejects empty limiters array', () => {
  assert.throws(() => rateLimit.multi({ limiters: [] }), SecurityError);
  assert.throws(() => rateLimit.multi({}), SecurityError);
});

test('multi: rejects limiters missing check()', () => {
  assert.throws(() => rateLimit.multi({ limiters: [{ check: () => {} }, {}] }), SecurityError);
});

test('fixed: rejects missing store or requests', () => {
  assert.throws(() => rateLimit.fixed({ requests: 5, window: '1m' }), SecurityError);
  assert.throws(() => rateLimit.fixed({ window: '1m', store: rateLimit.stores.memory() }), SecurityError);
});

test('tokenBucket: rejects missing capacity or refillRate', () => {
  const store = rateLimit.stores.memory();
  assert.throws(() => rateLimit.tokenBucket({ refillRate: 1, store }), SecurityError);
  assert.throws(() => rateLimit.tokenBucket({ capacity: 5, store }), SecurityError);
  store._stop();
});

// redis store (via a mock client)
//
// We don't spin up a real Redis in unit tests. The shared fake stands in for
// ioredis (`defineCommand`) and node-redis (options-object `eval`), and the
// script behaviour below mirrors INCR and READ, so these tests verify wire-up
// and result parsing, not the Lua.

function runScript(client, isIncr, key, args) {
  const live = client.kv.has(key) && client.expiry.get(key) > Date.now();
  if (isIncr) {
    const count = live ? Number(client.kv.get(key)) + 1 : 1;
    // INCR, then PEXPIRE on the first one: an expiry needs the key to exist.
    client.kv.set(key, String(count));
    if (!live) {
      client.expiry.set(key, Date.now() + Number(args[0]));
    }
  } else if (!live) {
    return [0, -1];
  }
  return [Number(client.kv.get(key)), client.expiry.get(key) - Date.now()];
}

function fakeIoredisClient() {
  const client = createFakeRedis({
    eval() {
      throw new Error('should have used defineCommand path');
    },
  });
  client._commands = {};
  client.defineCommand = (name, spec) => {
    client._commands[name] = spec;
    client[name] = async (key, arg) => runScript(client, name === 'exortekRlIncr', key, [arg]);
  };
  return client;
}

function fakeNodeRedisClient() {
  return createFakeRedis({
    dialect: 'node-redis',
    eval: ({ script, keys: [key], args, client }) => runScript(client, script.includes('INCR'), key, args),
  });
}

test('redisStore: rejects non-Redis clients', () => {
  assert.throws(() => rateLimit.stores.redis(null), SecurityError);
  assert.throws(() => rateLimit.stores.redis({}), SecurityError);
});

test('redisStore: incr/get roundtrip (ioredis path with defineCommand)', async () => {
  const client = fakeIoredisClient();
  const store = rateLimit.stores.redis(client);
  const a = await store.incr('user:1', 1000);
  const b = await store.incr('user:1', 1000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
  assert.ok(a.expiresAt > Date.now());
  assert.ok(client._commands.exortekRlIncr);
  assert.ok(client._commands.exortekRlRead);
});

test('redisStore: read is non-mutating (ioredis path)', async () => {
  const client = fakeIoredisClient();
  const store = rateLimit.stores.redis(client);
  await store.incr('k', 1000);
  const a = await store.read('k');
  const b = await store.read('k');
  assert.equal(a.count, 1);
  assert.equal(b.count, 1);
});

test('redisStore: read returns null for missing keys', async () => {
  const client = fakeIoredisClient();
  const store = rateLimit.stores.redis(client);
  assert.equal(await store.read('missing'), null);
  assert.equal(await store.get('missing'), null);
});

test('redisStore: uses eval fallback on node-redis clients', async () => {
  const client = fakeNodeRedisClient();
  const store = rateLimit.stores.redis(client);
  const a = await store.incr('k', 1000);
  const b = await store.incr('k', 1000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
  const r = await store.read('k');
  assert.equal(r.count, 2);
});

test('redisStore: keys are namespaced by prefix', async () => {
  const client = fakeIoredisClient();
  const store = rateLimit.stores.redis(client, { prefix: 'app:rl:' });
  await store.incr('user:1', 1000);
  assert.ok(client.kv.has('app:rl:user:1'));
});

test('redisStore: works end-to-end with fixed limiter', async () => {
  const client = fakeIoredisClient();
  const store = rateLimit.stores.redis(client);
  const limiter = rateLimit.fixed({ requests: 2, window: '1m', store });
  const r1 = await limiter.check({ key: 'ip' });
  const r2 = await limiter.check({ key: 'ip' });
  const r3 = await limiter.check({ key: 'ip' });
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.equal(r3.allowed, false);
});

test('withBan: engages ban after threshold consecutive denials', async () => {
  const store = rateLimit.stores.memory();
  const base = rateLimit.fixed({ requests: 1, window: '1m', store });
  const limiter = rateLimit.withBan(base, { store, threshold: 3, banDuration: '10m' });

  await limiter.check({ key: 'ip' }); // allowed
  await limiter.check({ key: 'ip' }); // denied #1
  await limiter.check({ key: 'ip' }); // denied #2
  const beforeBan = await limiter.check({ key: 'ip' }); // denied #3 → violation count hits threshold
  const afterBan = await limiter.check({ key: 'ip' }); // now short-circuited by ban

  assert.equal(beforeBan.allowed, false);
  assert.equal(afterBan.allowed, false);
  assert.ok(afterBan.retryAfter >= 500, `ban should surface a long retryAfter, got ${afterBan.retryAfter}`);
});

test('withBan: short-circuits base limiter while banned', async () => {
  const store = rateLimit.stores.memory();
  let baseCalls = 0;
  const base = {
    check: async () => {
      baseCalls++;
      return { allowed: false, remaining: 0, reset: new Date(Date.now() + 60_000), retryAfter: 60 };
    },
  };
  const limiter = rateLimit.withBan(base, { store, threshold: 1, banDuration: '5m', name: 'api' });

  await limiter.check({ key: 'ip' }); // one denial → hits threshold, bans
  const callsBefore = baseCalls;
  await limiter.check({ key: 'ip' });
  await limiter.check({ key: 'ip' });
  assert.equal(baseCalls, callsBefore, 'ban must short-circuit — base limiter should not be re-consulted');
});

test('withBan: concurrent denials past threshold all land in the ban window (no violation is lost)', async () => {
  // Regression scaffold for the classic "check → incr → set" TOCTOU: if two
  // concurrent denials race through the wrapper, the second could compute
  // count == threshold before the first has written the ban key. Under the
  // memory store's atomic incr the count is monotone, so both violations
  // are visible and the ban engages deterministically.
  const store = rateLimit.stores.memory();
  const base = {
    // A limiter that denies every call — simulates a bucket already at zero.
    check: async () => ({ allowed: false, remaining: 0, reset: new Date(Date.now() + 60_000), retryAfter: 60 }),
  };
  const limiter = rateLimit.withBan(base, { store, threshold: 5, banDuration: '10m', name: 'api' });

  const results = await Promise.all(Array.from({ length: 20 }, () => limiter.check({ key: 'ip' })));
  assert.equal(
    results.every(r => r.allowed === false),
    true,
  );
  const followUp = await limiter.check({ key: 'ip' });
  assert.equal(followUp.allowed, false);
  assert.ok(followUp.retryAfter >= 500, 'a subsequent request should hit the ban window');
});

// Atomic store extras: decr + compareAndSet

test('memoryStore.decr: decrements an existing key, never below zero, never creates', async () => {
  const store = rateLimit.stores.memory();
  await store.incr('k', 60_000);
  await store.incr('k', 60_000);
  await store.decr('k');
  assert.equal((await store.get('k')).count, 1);
  await store.decr('k');
  await store.decr('k'); // already 0 — must clamp, not go negative
  assert.equal((await store.get('k')).count, 0);
  await store.decr('missing'); // must not create the key
  assert.equal(await store.get('missing'), null);
  store._stop();
});

test('memoryStore.compareAndSet: CAS semantics', async () => {
  const store = rateLimit.stores.memory();
  // expected null = key must not exist
  assert.equal(await store.compareAndSet('k', null, 'a|1', 60_000), true);
  assert.equal(await store.compareAndSet('k', null, 'b|2', 60_000), false);
  // matching expected wins, stale expected loses
  assert.equal(await store.compareAndSet('k', 'a|1', 'b|2', 60_000), true);
  assert.equal(await store.compareAndSet('k', 'a|1', 'c|3', 60_000), false);
  assert.equal((await store.get('k')).count, 'b|2');
  store._stop();
});

test('sliding: rejected requests roll back via decr without racing concurrent incrs', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.sliding({ requests: 3, window: '1m', store });
  // Burst well past the limit concurrently. With the old set()-based
  // rollback, interleaved rollbacks could clobber concurrent increments
  // and drive the counter DOWN, letting later requests through.
  const results = await Promise.all(Array.from({ length: 20 }, () => limiter.check({ key: 'u' })));
  const allowed = results.filter(r => r.allowed).length;
  assert.equal(allowed, 3);
  // And the counter must not have been rolled back below the allowed count.
  const after = await limiter.check({ key: 'u' });
  assert.equal(after.allowed, false);
  store._stop();
});

test('tokenBucket: concurrent burst can never overspend capacity (CAS)', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.tokenBucket({ capacity: 5, refillRate: 0.001, store });
  const results = await Promise.all(Array.from({ length: 25 }, () => limiter.check({ key: 'u' })));
  const allowed = results.filter(r => r.allowed).length;
  assert.equal(allowed, 5);
  store._stop();
});

test('leakyBucket: concurrent burst can never exceed capacity (CAS)', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.leakyBucket({ capacity: 5, leakRate: 0.001, store });
  const results = await Promise.all(Array.from({ length: 25 }, () => limiter.check({ key: 'u' })));
  const allowed = results.filter(r => r.allowed).length;
  assert.equal(allowed, 5);
  store._stop();
});

test('tokenBucket: still works on stores without compareAndSet (fallback path)', async () => {
  const base = rateLimit.stores.memory();
  // A custom store exposing only the required surface — no decr, no CAS.
  const store = rateLimit.stores.custom({
    get: k => base.get(k),
    incr: (k, t) => base.incr(k, t),
    set: (k, c, t) => base.set(k, c, t),
    delete: k => base.delete(k),
  });
  const limiter = rateLimit.tokenBucket({ capacity: 2, refillRate: 0.001, store });
  assert.equal((await limiter.check({ key: 'u' })).allowed, true);
  assert.equal((await limiter.check({ key: 'u' })).allowed, true);
  assert.equal((await limiter.check({ key: 'u' })).allowed, false);
  base._stop();
});

for (const algo of ['tokenBucket', 'leakyBucket']) {
  const make = (capacity, rate, store) =>
    algo === 'tokenBucket'
      ? rateLimit.tokenBucket({ capacity, refillRate: rate, store })
      : rateLimit.leakyBucket({ capacity, leakRate: rate, store });

  test(`${algo}: 500 concurrent checks on one key are all allowed while tokens remain`, async () => {
    const store = rateLimit.stores.memory();
    const limiter = make(10_000, 1, store);
    const results = await Promise.all(Array.from({ length: 500 }, () => limiter.check({ key: 'u' })));
    assert.equal(results.filter(r => !r.allowed).length, 0);
    store._stop();
  });

  test(`${algo}: capacity 5 with 50 concurrent checks admits exactly 5`, async () => {
    const store = rateLimit.stores.memory();
    const limiter = make(5, 0.001, store);
    const results = await Promise.all(Array.from({ length: 50 }, () => limiter.check({ key: 'u' })));
    assert.equal(results.filter(r => r.allowed).length, 5);
    store._stop();
  });

  test(`${algo}: a store with takeToken is called once per check`, async () => {
    const base = rateLimit.stores.memory();
    let calls = 0;
    const store = rateLimit.stores.custom({
      get: () => assert.fail('get must not be called'),
      incr: () => assert.fail('incr must not be called'),
      set: () => assert.fail('set must not be called'),
      delete: k => base.delete(k),
      compareAndSet: () => assert.fail('compareAndSet must not be called'),
      takeToken: (k, params) => {
        calls++;
        return base.takeToken(k, params);
      },
    });
    const limiter = make(10_000, 1, store);
    await Promise.all(Array.from({ length: 100 }, () => limiter.check({ key: 'u' })));
    assert.equal(calls, 100);
    base._stop();
  });

  test(`${algo}: CAS-only stores admit concurrent checks on a networked-like store`, async () => {
    const base = rateLimit.stores.memory();
    const tick = () => new Promise(resolve => setImmediate(resolve));
    const store = rateLimit.stores.custom({
      get: async k => (await tick(), base.get(k)),
      incr: (k, t) => base.incr(k, t),
      set: (k, c, t) => base.set(k, c, t),
      delete: k => base.delete(k),
      compareAndSet: async (k, e, v, t, h) => (await tick(), base.compareAndSet(k, e, v, t, h)),
    });
    const limiter = make(10_000, 1, store);
    // The retry loop is bounded by time, not by attempts. Freeze the clock so
    // a loaded machine (the whole suite in parallel) cannot run the budget
    // out: the check is that losers keep retrying, not how fast they do.
    const realNow = Date.now;
    const frozen = realNow();
    Date.now = () => frozen;
    try {
      const results = await Promise.all(Array.from({ length: 100 }, () => limiter.check({ key: 'u' })));
      assert.equal(results.filter(r => !r.allowed).length, 0);
    } finally {
      Date.now = realNow;
      base._stop();
    }
  });
}

test('token / leaky bucket: polling every millisecond does not speed up the refill', async () => {
  for (const algo of ['tokenBucket', 'leakyBucket']) {
    const realNow = Date.now;
    let now = 1_000_000;
    Date.now = () => now;
    const store = rateLimit.stores.memory();
    try {
      const rate = 0.6;
      const lim = rateLimit[algo](
        algo === 'tokenBucket' ? { capacity: 1, refillRate: rate, store } : { capacity: 1, leakRate: rate, store },
      );
      let allowed = 0;
      for (let t = 0; t < 20_000; t++) {
        if ((await lim.check({ key: 'k' })).allowed) {
          allowed++;
        }
        now += 1;
      }
      // 1 initial + 0.6/s over 20 s.
      assert.ok(allowed <= 13, `${algo}: ${allowed} allowed in 20 s at 0.6/s`);
    } finally {
      Date.now = realNow;
      store._stop();
    }
  }
});

test('parseDuration rejects a prototype member as a unit instead of returning NaN', () => {
  assert.throws(() => parseDuration('1constructor'), SecurityError);
});

// Bounded memory store: attacker-chosen keys must not lift a throttle

test('memoryStore: an active ban survives a flood of new keys', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 100 });
  const limiter = rateLimit.withBan(rateLimit.fixed({ requests: 1, window: '1h', store }), {
    store,
    threshold: 1,
    banDuration: '1h',
  });
  await limiter.check({ key: 'victim' });
  await limiter.check({ key: 'victim' }); // denied, ban armed
  for (let i = 0; i < 500; i++) {
    await store.incr(`junk${i}`, 60_000).catch(() => {});
  }
  const res = await limiter.check({ key: 'victim' });
  assert.equal(res.allowed, false);
  store._stop();
});

test('memoryStore: an over-limit counter survives a flood of new keys', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 50 });
  const limiter = rateLimit.fixed({ requests: 2, window: '1h', store });
  for (let i = 0; i < 3; i++) {
    await limiter.check({ key: 'victim' });
  }
  for (let i = 0; i < 500; i++) {
    await limiter.check({ key: `junk${i}` });
  }
  assert.equal((await limiter.check({ key: 'victim' })).allowed, false);
  store._stop();
});

test('memoryStore: a store full of protected keys refuses only the new key', async () => {
  const store = rateLimit.stores.memory({ maxKeys: 2 });
  const limiter = rateLimit.fixed({ requests: 1, window: '1h', store });
  for (const key of ['a', 'b']) {
    await limiter.check({ key });
    await limiter.check({ key }); // over limit: protected
  }
  await assert.rejects(limiter.check({ key: 'c' }), err => err.code === 'STORE_FULL');
  assert.equal((await limiter.check({ key: 'a' })).allowed, false);
  store._stop();
});

test('memoryStore: a throttled sliding key is not evicted', async () => {
  for (const decr of [true, false]) {
    const memory = rateLimit.stores.memory({ maxKeys: 2 });
    // Without `decr`, sliding rolls back through `set`.
    const store = decr ? memory : { ...memory, decr: undefined };
    const limiter = rateLimit.sliding({ requests: 1, window: '1h', store });
    for (const key of ['a', 'b']) {
      await limiter.check({ key });
      assert.equal((await limiter.check({ key })).allowed, false);
    }
    await assert.rejects(limiter.check({ key: 'c' }), err => err.code === 'STORE_FULL');
    assert.equal((await limiter.check({ key: 'a' })).allowed, false);
    memory._stop();
  }
});

test('memoryStore: the previous window of a throttled sliding key is not evicted', async () => {
  const realNow = Date.now;
  const windowStart = 60_000 * 1000;
  let now = windowStart;
  Date.now = () => now;
  try {
    for (const decr of [true, false]) {
      now = windowStart;
      const memory = rateLimit.stores.memory({ maxKeys: 4 });
      // Without `decr`, sliding rolls back through `set`.
      const store = decr ? memory : { ...memory, decr: undefined };
      const limiter = rateLimit.sliding({ requests: 2, window: '60s', store });
      // Spend the whole budget without ever being rejected.
      await limiter.check({ key: 'a' });
      await limiter.check({ key: 'a' });
      // Next window: rejected only because of the previous bucket.
      now = windowStart + 61_000;
      assert.equal((await limiter.check({ key: 'a' })).allowed, false);
      for (let i = 0; i < 10; i++) {
        await store.incr(`flood-${i}`, 60_000);
      }
      assert.equal((await limiter.check({ key: 'a' })).allowed, false);
      // Once the window stops counting, the caller is let through again.
      now = windowStart + 120_000;
      assert.equal((await limiter.check({ key: 'a' })).allowed, true);
      memory._stop();
    }
  } finally {
    Date.now = realNow;
  }
});

test('fixed: reset and retryAfter point at the window boundary', async () => {
  const realNow = Date.now;
  const windowStart = 60_000 * 1000;
  let now = windowStart + 30_000;
  Date.now = () => now;
  const store = rateLimit.stores.memory();
  try {
    const limiter = rateLimit.fixed({ requests: 1, window: '60s', store });
    await limiter.check({ key: 'u' });
    now = windowStart + 59_000;
    const denied = await limiter.check({ key: 'u' });
    assert.equal(denied.allowed, false);
    assert.equal(denied.retryAfter, 1);
    assert.equal(denied.reset.getTime(), windowStart + 60_000);
  } finally {
    Date.now = realNow;
    store._stop();
  }
});

// Namespaces: limiters sharing a store must not share counters

test('namespace: fixed limiters with different limits on one store are independent', async () => {
  const store = rateLimit.stores.memory();
  const api = rateLimit.fixed({ requests: 100, window: '1h', store });
  const login = rateLimit.fixed({ requests: 2, window: '1h', store });
  for (let i = 0; i < 5; i++) {
    await api.check({ key: 'u' });
  }
  assert.equal((await login.check({ key: 'u' })).allowed, true);
  assert.equal((await login.check({ key: 'u' })).allowed, true);
  assert.equal((await login.check({ key: 'u' })).allowed, false);
  store._stop();
});

test('namespace: token buckets with different refill rates on one store are independent', async () => {
  const store = rateLimit.stores.memory();
  const strict = rateLimit.tokenBucket({ capacity: 1, refillRate: 0.0001, store });
  const generous = rateLimit.tokenBucket({ capacity: 1000, refillRate: 1000, store });
  await strict.check({ key: 'u' });
  assert.equal((await strict.check({ key: 'u' })).allowed, false);
  await new Promise(r => setTimeout(r, 10)); // let the generous bucket refill
  await generous.check({ key: 'u' });
  assert.equal((await strict.check({ key: 'u' })).allowed, false, 'generous limiter must not refill the strict one');
  store._stop();
});

test('namespace: leaky buckets and sliding limiters with different configs are independent', async () => {
  const store = rateLimit.stores.memory();
  const a = rateLimit.leakyBucket({ capacity: 1, leakRate: 0.0001, store });
  const b = rateLimit.leakyBucket({ capacity: 1000, leakRate: 1000, store });
  await a.check({ key: 'u' });
  await b.check({ key: 'u' });
  assert.equal((await a.check({ key: 'u' })).allowed, false);
  const s1 = rateLimit.sliding({ requests: 1, window: '1h', store });
  const s2 = rateLimit.sliding({ requests: 50, window: '1h', store });
  await s2.check({ key: 'u' });
  assert.equal((await s1.check({ key: 'u' })).allowed, true);
  store._stop();
});

test('namespace: an explicit name separates limiters with identical config', async () => {
  const store = rateLimit.stores.memory();
  const a = rateLimit.fixed({ requests: 1, window: '1h', store, name: 'login' });
  const b = rateLimit.fixed({ requests: 1, window: '1h', store, name: 'otp' });
  await a.check({ key: 'u' });
  assert.equal((await a.check({ key: 'u' })).allowed, false);
  assert.equal((await b.check({ key: 'u' })).allowed, true);
  store._stop();
});

test('namespace: name false keeps the legacy shared keys', async () => {
  const store = rateLimit.stores.memory();
  const a = rateLimit.fixed({ requests: 1, window: '1h', store, name: false });
  const b = rateLimit.fixed({ requests: 1, window: '1h', store, name: false });
  await a.check({ key: 'u' });
  assert.equal((await b.check({ key: 'u' })).allowed, false);
  const bucketId = Math.floor(Date.now() / 3_600_000);
  assert.ok(await store.read(`f:u:${bucketId}`));
  store._stop();
});

test('namespace: withBan bans are scoped to the wrapped limiter', async () => {
  const store = rateLimit.stores.memory();
  const a = rateLimit.withBan(rateLimit.fixed({ requests: 1, window: '1h', store, name: 'a' }), {
    store,
    threshold: 1,
    banDuration: '1h',
  });
  const b = rateLimit.withBan(rateLimit.fixed({ requests: 1, window: '1h', store, name: 'b' }), {
    store,
    threshold: 1,
    banDuration: '1h',
  });
  await a.check({ key: 'u' });
  await a.check({ key: 'u' }); // denied, ban armed on a
  assert.equal((await a.check({ key: 'u' })).allowed, false);
  assert.equal((await b.check({ key: 'u' })).allowed, true);
  store._stop();
});

test('namespace: two withBan(multi()) wrappers on one store keep their bans apart', async () => {
  const store = rateLimit.stores.memory();
  const wrap = name =>
    rateLimit.withBan(
      rateLimit.multi({
        limiters: [
          rateLimit.fixed({ requests: 1, window: '1h', store, name: `${name}-min` }),
          rateLimit.fixed({ requests: 10, window: '1h', store, name: `${name}-hour` }),
        ],
      }),
      { store, threshold: 1, banDuration: '1h' },
    );
  const search = wrap('search');
  const login = wrap('login');
  await search.check({ key: 'u' });
  await search.check({ key: 'u' }); // denied: search bans u
  assert.equal((await search.check({ key: 'u' })).allowed, false);
  assert.equal((await login.check({ key: 'u' })).allowed, true);
  assert.equal(
    rateLimit.multi({ limiters: [rateLimit.fixed({ requests: 1, window: '1h', store, name: 'a' })], name: 'm' })
      .namespace,
    'm:',
  );
  store._stop();
});

test('namespace: withBan over fixed and over sliding with equal settings keep their bans apart', async () => {
  const store = rateLimit.stores.memory();
  const opts = { store, threshold: 1, banDuration: '1h' };
  const fixed = rateLimit.withBan(rateLimit.fixed({ requests: 1, window: '1h', store }), opts);
  const sliding = rateLimit.withBan(rateLimit.sliding({ requests: 1, window: '1h', store }), opts);
  await fixed.check({ key: 'u' });
  await fixed.check({ key: 'u' }); // denied: fixed bans u
  assert.equal((await fixed.check({ key: 'u' })).allowed, false);
  assert.equal((await sliding.check({ key: 'u' })).allowed, true);
  store._stop();
});

test('namespace: withBan over a limiter without a namespace needs a name', () => {
  const store = rateLimit.stores.memory();
  const bare = { check: async () => ({ allowed: true, remaining: 1, reset: null, retryAfter: null }) };
  assert.throws(() => rateLimit.withBan(bare, { store, threshold: 1, banDuration: '1h' }), /name is required/);
  assert.throws(
    () =>
      rateLimit.withBan(rateLimit.fixed({ requests: 1, window: '1h', store, name: false }), {
        store,
        threshold: 1,
        banDuration: '1h',
      }),
    /name is required/,
  );
  rateLimit.withBan(bare, { store, threshold: 1, banDuration: '1h', name: false });
  rateLimit.withBan(bare, { store, threshold: 1, banDuration: '1h', name: 'api' });
  store._stop();
});

test('namespace: rejects a bad name', () => {
  const store = rateLimit.stores.memory();
  for (const name of ['', 'a:b', 5, null]) {
    assert.throws(() => rateLimit.fixed({ requests: 1, window: '1h', store, name }), SecurityError);
  }
  store._stop();
});

test('limiter results carry the configured limit and window (seconds)', async () => {
  const store = rateLimit.stores.memory();
  const win = { requests: 5, window: '1m', store };
  const cases = [
    [rateLimit.fixed(win), 5, 60],
    [rateLimit.sliding(win), 5, 60],
    [rateLimit.tokenBucket({ capacity: 10, refillRate: 2, store }), 10, 5],
    [rateLimit.leakyBucket({ capacity: 10, leakRate: 2, store }), 10, 5],
  ];
  for (const [limiter, limit, window] of cases) {
    const r = await limiter.check({ key: 'k' });
    assert.equal(r.limit, limit);
    assert.equal(r.window, window);
  }
  const layered = rateLimit.multi({
    limiters: [rateLimit.fixed({ requests: 100, window: '1h', store }), rateLimit.fixed({ ...win, name: 'burst' })],
  });
  const m = await layered.check({ key: 'm' });
  assert.equal(m.limit, 5, 'multi reports the tightest limiter');
  assert.equal(m.window, 60);
  store._stop();
});

test('withBan: a store missing incr/set is rejected at construction', () => {
  const base = rateLimit.fixed({ requests: 1, window: '1h', store: rateLimit.stores.memory() });
  assert.throws(
    () => rateLimit.withBan(base, { store: { get: async () => null }, threshold: 1, banDuration: '1m' }),
    SecurityError,
  );
});

test('leakyBucket and tokenBucket agree on a shared schedule, each keeping its own state encoding', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_000_000 });
  const store = rateLimit.stores.memory();
  const token = rateLimit.tokenBucket({ capacity: 5, refillRate: 2, store });
  const leaky = rateLimit.leakyBucket({ capacity: 5, leakRate: 2, store });
  const gaps = [0, 0, 0, 0, 0, 0, 100, 400, 500, 0, 2000, 0, 0, 250, 250, 10_000, 0, 0, 0, 0, 0, 0, 750];
  for (const [step, gap] of gaps.entries()) {
    t.mock.timers.tick(gap);
    assert.deepEqual(await leaky.check({ key: 'u' }), await token.check({ key: 'u' }), `step ${step}`);
  }

  // Stored state from earlier releases stays readable: tokens left for
  // tokenBucket, fill level for leakyBucket, both in thousandths.
  await token.check({ key: 'v' });
  await leaky.check({ key: 'v' });
  assert.equal((await store.get(`tb:${token.namespace}v`)).count, `4000|${Date.now()}`);
  assert.equal((await store.get(`lb:${leaky.namespace}v`)).count, `1000|${Date.now()}`);
  store._stop();
});

test('redisStore: an ioredis-shaped wrapper without defineCommand gets positional EVAL and whole-ms TTLs', async () => {
  const calls = [];
  const client = {
    status: 'ready',
    async eval(...args) {
      calls.push(args.slice(1));
      return [1, 1000];
    },
    async set() {},
    async del() {},
  };
  const store = rateLimit.stores.redis(client);
  await store.incr('k', 999.5);
  await store.compareAndSet('k', null, '1|2', 999.5);
  assert.deepEqual(calls, [
    [1, 'rl:k', '1000'],
    [1, 'rl:k', '__absent__', '1|2', '1000'],
  ]);
});

test('presets.login allows 5 attempts per 15 minutes under the "login" namespace', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.presets.login({ store });
  assert.equal(limiter.namespace, 'login:');
  for (let i = 0; i < 5; i++) {
    assert.equal((await limiter.check({ key: 'u' })).allowed, true);
  }
  const denied = await limiter.check({ key: 'u' });
  assert.equal(denied.allowed, false);
  assert.equal(denied.limit, 5);
  assert.equal(denied.window, 900);
  store._stop();
});

test('presets.login takes overrides and still needs a store', async () => {
  const store = rateLimit.stores.memory();
  const limiter = rateLimit.presets.login({ store, requests: 1, window: '1m', name: 'otp' });
  assert.equal(limiter.namespace, 'otp:');
  assert.equal((await limiter.check({ key: 'u' })).allowed, true);
  assert.equal((await limiter.check({ key: 'u' })).allowed, false);
  assert.throws(() => rateLimit.presets.login(), SecurityError);
  store._stop();
});

test('redis store: dialect names the driver behind a wrapper that hides it', async () => {
  const calls = [];
  const inner = createFakeRedis({
    dialect: 'ioredis',
    eval: ({ keys, args }) => {
      calls.push({ keys, args });
      return [1, 1000];
    },
  });
  const wrapper = {
    eval: (...a) => inner.eval(...a),
    set: (...a) => inner.set(...a),
    del: (...a) => inner.del(...a),
    get: (...a) => inner.get(...a),
  };
  const store = rateLimit.stores.redis(wrapper, { dialect: 'ioredis' });
  await store.incr('k', 1000);
  assert.deepEqual(calls[0].keys, ['rl:k']);
  assert.deepEqual(calls[0].args, ['1000']);
  assert.throws(() => rateLimit.stores.redis(wrapper, { dialect: 'upstash' }), /dialect/);
});

test('sliding: the current count and the previous window are read in one round trip', async () => {
  const memory = rateLimit.stores.memory();
  let inFlight = 0;
  let peak = 0;
  const slow =
    fn =>
    async (...args) => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise(r => setTimeout(r, 5));
      inFlight--;
      return fn(...args);
    };
  const store = rateLimit.stores.custom({
    get: slow(memory.get),
    incr: slow(memory.incr),
    set: slow(memory.set),
    delete: slow(memory.delete),
    decr: slow(memory.decr),
  });
  const limiter = rateLimit.sliding({ requests: 5, window: '1m', store });
  await limiter.check({ key: 'k' });
  assert.equal(peak, 2);
  memory._stop();
});
