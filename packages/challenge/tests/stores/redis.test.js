import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';
import { ChallengeError, ErrorCode } from '../../src/index.js';

// The INCR script's contract, `[count, pttl]`, on top of the shared fake.
function fakeClient() {
  return createFakeRedis({
    eval({ keys: [key], args: [ttl], client }) {
      const count = Number(client.kv.get(key) ?? 0) + 1;
      if (count === 1 || client.expiry.get(key) <= Date.now()) {
        client.kv.set(key, '1');
        client.expiry.set(key, Date.now() + Number(ttl));
        return [1, Number(ttl)];
      }
      client.kv.set(key, String(count));
      return [count, Math.max(1, client.expiry.get(key) - Date.now())];
    },
  });
}

test('rejects a client that lacks eval', () => {
  assert.throws(
    () => redisStore({}),
    err => err instanceof ChallengeError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test('incr: round-trips against a Lua-shaped fake client', async () => {
  const store = redisStore(fakeClient());
  const a = await store.incr('k', 60_000);
  const b = await store.incr('k', 60_000);
  assert.equal(a.count, 1);
  assert.equal(b.count, 2);
});

test('incr: coerces string return values (Upstash HTTP driver shape)', async () => {
  const client = {
    async eval() {
      return ['3', '12345'];
    },
  };
  const store = redisStore(client);
  const r = await store.incr('k', 60_000);
  assert.equal(r.count, 3);
  assert.ok(r.expiresAt > Date.now());
});

test('incr: falls back to ttlMs when pttl is missing / non-positive', async () => {
  const client = {
    async eval() {
      return [1, -1];
    },
  };
  const store = redisStore(client);
  const before = Date.now();
  const r = await store.incr('k', 60_000);
  assert.equal(r.count, 1);
  assert.ok(r.expiresAt >= before + 60_000 - 100);
});

test('keyPrefix: prepended before every call', async () => {
  let seenKey;
  const client = {
    // ioredis-shaped: positional EVAL args.
    status: 'ready',
    async eval(_s, _n, key) {
      seenKey = key;
      return [1, 1000];
    },
  };
  const store = redisStore(client, { keyPrefix: 'myapp:chall:' });
  await store.incr('abc', 1000);
  assert.equal(seenKey, 'myapp:chall:abc');
});
