import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { MagicLinkError, ErrorCode, createMagicLink, revokeAllForEmail, verifyMagicLink } from '../../src/index.js';

/**
 * The shared fake plus enough of `eval` to run the store's scripts (put,
 * consume, get-and-consume, revoke) and INCR_RATE_SCRIPT semantics. The real
 * scripts run in the integration suite.
 */
function fakeClient(options = {}) {
  const read = (client, key) => {
    if ((client.expiry.get(key) ?? Infinity) <= Date.now()) {
      client.kv.delete(key);
      client.expiry.delete(key);
    }
    return client.kv.get(key);
  };
  const consumed = raw => JSON.parse(raw).consumedAt != null;
  const stamp = (client, key, raw, at) => client.kv.set(key, `${raw.slice(0, -1)},"consumedAt":${Number(at)}}`);
  return createFakeRedis({
    ...options,
    eval({ script, keys, args, client }) {
      const [key] = keys;
      // REVOKE_SCRIPT — stamps every listed link of one email.
      if (script.includes('for i = 3, #KEYS')) {
        let count = 0;
        for (let i = 2; i < keys.length; i++) {
          const id = args[i];
          const raw = read(client, keys[i]);
          const record = raw && JSON.parse(raw);
          if (!record || (record.id === id && record.email !== args[1])) {
            client.sets.get(keys[0])?.delete(id);
            client.sets.get(keys[1])?.delete(id);
          } else if (record.id === id && !consumed(raw)) {
            stamp(client, keys[i], raw, args[0]);
            count += 1;
          }
        }
        return count;
      }
      // GET_AND_CONSUME_SCRIPT — returns the record as it was.
      if (script.includes('return raw')) {
        const raw = read(client, key);
        if (!raw) {
          return null;
        }
        if (!consumed(raw)) {
          stamp(client, key, raw, args[0]);
        }
        return raw;
      }
      // PUT_SCRIPT — record, index entry, index expiry.
      if (script.includes("'SADD'")) {
        const ttlMs = Number(args[1]);
        client.kv.set(key, args[0]);
        client.expiry.set(key, Date.now() + ttlMs);
        if (keys[1]) {
          client.sets.set(keys[1], (client.sets.get(keys[1]) ?? new Set()).add(args[2]));
        }
        return 1;
      }
      // CONSUME_SCRIPT — flips consumedAt in-place.
      if (script.includes('"consumedAt":')) {
        const raw = read(client, key);
        if (!raw || consumed(raw)) {
          return 0;
        }
        stamp(client, key, raw, args[0]);
        return 1;
      }
      // INCR_RATE_SCRIPT — INCR + PEXPIRE on first hit.
      if (script.includes("redis.call('INCR', key)")) {
        const ttlMs = Number(args[0]);
        const now = Date.now();
        const existing = client.kv.get(key);
        if (existing === undefined || (client.expiry.get(key) ?? 0) <= now) {
          client.kv.set(key, '1');
          client.expiry.set(key, now + ttlMs);
          return [1, ttlMs];
        }
        const next = Number(existing) + 1;
        client.kv.set(key, String(next));
        return [next, (client.expiry.get(key) ?? now + ttlMs) - now];
      }
      return null;
    },
  });
}

/**
 * Count the commands a store sends: wraps every method of `client` whose
 * name is a Redis command, in either driver's spelling.
 */
function countingClient(client) {
  const sent = [];
  const COMMANDS = new Set([
    'get',
    'set',
    'del',
    'eval',
    'mget',
    'sadd',
    'srem',
    'smembers',
    'scard',
    'pexpire',
    'pttl',
  ]);
  const proxy = new Proxy(client, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver);
      if (typeof prop === 'string' && typeof value === 'function' && COMMANDS.has(prop.toLowerCase())) {
        return (...args) => {
          sent.push(prop.toLowerCase());
          return value.apply(target, args);
        };
      }
      return value;
    },
  });
  return { client: proxy, sent };
}

function newRecord(id, email) {
  return {
    id,
    email,
    createdAt: Date.now(),
    expiresAt: Date.now() + 60_000,
  };
}

test('rejects a client that lacks the required methods', () => {
  assert.throws(
    () => redisStore({}),
    err => err instanceof MagicLinkError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('put + getById against a fake ioredis client', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('id1', 'a@x.com'));
  const back = await store.getById('id1');
  assert.equal(back.id, 'id1');
  assert.equal(back.email, 'a@x.com');
});

test('consume: atomic — second call returns false', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('id1', 'a@x.com'));
  assert.equal(await store.consume('id1'), true);
  assert.equal(await store.consume('id1'), false);
});

test('listByEmail: prunes dead index references', async () => {
  const client = fakeClient();
  const store = redisStore(client);
  await store.put(newRecord('alive', 'u@x.com'));
  await client.sadd('mlink:e:u@x.com', 'ghost');
  const rows = await store.listByEmail('u@x.com');
  const ids = rows.map(r => r.id);
  assert.deepEqual(ids, ['alive']);
});

test('revokeByEmail: returns count of newly-consumed records', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('a', 'u@x.com'));
  await store.put(newRecord('b', 'u@x.com'));
  await store.consume('a'); // already used
  const n = await store.revokeByEmail('u@x.com');
  assert.equal(n, 1);
});

test('incrRate: first call count=1, second count=2', async () => {
  const store = redisStore(fakeClient());
  const a = await store.incrRate('u@x.com', 60_000);
  const b = await store.incrRate('u@x.com', 60_000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
});

test('keyPrefix override: prepended everywhere', async () => {
  const client = fakeClient();
  const store = redisStore(client, { keyPrefix: 'myapp:mlink:' });
  await store.put(newRecord('id1', 'a@x.com'));
  assert.ok(client.kv.has('myapp:mlink:id1'));
  assert.ok(client.sets.has('myapp:mlink:e:mlink:a@x.com'));
});

test('redisStore: revokeByEmail works when destructured from the store', async () => {
  const store = redisStore(fakeClient());
  await store.put({ id: 'a', email: 'x@example.com', expiresAt: Date.now() + 60_000 });
  const { revokeByEmail } = store;
  assert.equal(await revokeByEmail('x@example.com'), 1);
});

for (const dialect of ['ioredis', 'node-redis']) {
  test(`round trips per call [${dialect}]`, async () => {
    const { client, sent } = countingClient(fakeClient({ dialect }));
    const store = redisStore(client);
    const SECRET = 'thirty-two-byte-secret-for-magic-tests!';
    const base = { secret: SECRET, baseUrl: 'https://app.example/v', expiresIn: '15m', store };

    const plain = await createMagicLink({ ...base, email: 'a@x.com', maxPendingPerEmail: Infinity });
    assert.deepEqual(sent.splice(0), ['eval'], 'create without a pending cap: one script');

    assert.equal((await verifyMagicLink(plain.token, { secret: SECRET, store })).valid, true);
    assert.deepEqual(sent.splice(0), ['eval'], 'verify + consume: one script');
    assert.equal((await verifyMagicLink(plain.token, { secret: SECRET, store })).reason, 'consumed');
    sent.length = 0;

    const now = Date.now();
    for (let i = 0; i < 7; i++) {
      await createMagicLink({ ...base, email: 'b@x.com', maxPendingPerEmail: Infinity, now: now + i });
    }
    sent.length = 0;
    await createMagicLink({ ...base, email: 'b@x.com', maxPendingPerEmail: 3, now: now + 10 });
    assert.deepEqual(
      sent.splice(0).sort(),
      ['eval', 'eval', 'eval', 'eval', 'eval', 'eval', 'mget', 'smembers', 'smembers'],
      'create that trims 5 links: put beside the listing, then the 5 revocations sent together',
    );

    assert.equal(await revokeAllForEmail('b@x.com', { store }), 3);
    assert.deepEqual(sent.splice(0).sort(), ['eval', 'smembers', 'smembers'], 'revoke of N links: three commands');
  });
}

test('getAndConsume returns the record once with consumed: true, then consumed: false', async () => {
  const store = redisStore(fakeClient());
  await store.put(newRecord('id1', 'a@x.com'));
  const first = await store.getAndConsume('id1');
  assert.equal(first.consumed, true);
  assert.equal(first.record.email, 'a@x.com');
  const second = await store.getAndConsume('id1');
  assert.equal(second.consumed, false);
  assert.equal(await store.getAndConsume('missing'), null);
});

test('revokeByEmail prunes ids whose record is gone or moved to another email', async () => {
  const client = fakeClient();
  const store = redisStore(client);
  await store.put(newRecord('a', 'u@x.com'));
  await store.put(newRecord('moved', 'other@x.com'));
  await client.sadd('mlink:e:mlink:u@x.com', 'ghost');
  await client.sadd('mlink:e:u@x.com', 'moved');
  assert.equal(await store.revokeByEmail('u@x.com'), 1);
  assert.deepEqual([...client.sets.get('mlink:e:mlink:u@x.com')], ['a']);
  assert.deepEqual([...client.sets.get('mlink:e:u@x.com')], []);
  assert.equal((await store.getById('moved')).consumedAt, undefined);
});
