import { describe, test, afterEach } from 'node:test';
import assert from 'node:assert/strict';

import { createMemoryIncrStore, createRedisIncrStore } from '../src/incr-store.js';

describe('createMemoryIncrStore', () => {
  let store;
  afterEach(() => store?._stop());

  test('first incr returns count 1', async () => {
    store = createMemoryIncrStore();
    const res = await store.incr('k1', 10_000);
    assert.equal(res.count, 1);
    assert.ok(res.expiresAt > Date.now() - 100);
  });

  test('second incr returns count 2', async () => {
    store = createMemoryIncrStore();
    await store.incr('k1', 10_000);
    const res = await store.incr('k1', 10_000);
    assert.equal(res.count, 2);
  });

  test('expired entry resets to count 1', async () => {
    store = createMemoryIncrStore({ sweepMs: 60_000 });
    await store.incr('k1', 1);
    await new Promise(r => setTimeout(r, 10));
    const res = await store.incr('k1', 10_000);
    assert.equal(res.count, 1);
  });

  test('a full store never evicts a live counter — it fails closed', async () => {
    store = createMemoryIncrStore({ maxKeys: 2 });
    await store.incr('a', 60_000);
    await store.incr('b', 60_000);
    // Evicting 'a' would reset its count (a rate limit, a replay marker).
    await assert.rejects(store.incr('c', 60_000), err => {
      assert.equal(err.code, 'STORE_FULL');
      assert.equal(err.details.maxKeys, 2);
      return true;
    });
    assert.equal((await store.incr('a', 60_000)).count, 2);
  });

  test('a counter under its limit hint is evictable, an over-limit one is not', async () => {
    store = createMemoryIncrStore({ maxKeys: 2 });
    await store.incr('victim', 60_000, { limit: 2 });
    await store.incr('victim', 60_000, { limit: 2 });
    await store.incr('victim', 60_000, { limit: 2 }); // 3 > 2: over limit, protected
    await store.incr('quiet', 60_000, { limit: 5 }); // 1 <= 5: evictable
    assert.equal((await store.incr('new', 60_000, { limit: 5 })).count, 1);
    assert.equal((await store.incr('victim', 60_000, { limit: 2 })).count, 4);
    assert.equal((await store.incr('quiet', 60_000, { limit: 5 })).count, 1); // was evicted
  });

  test('eviction prefers a fresh counter over one close to its limit', async () => {
    store = createMemoryIncrStore({ maxKeys: 3 });
    for (let i = 0; i < 3; i++) {
      await store.incr('target', 60_000, { limit: 3 }); // at the limit, still evictable
    }
    for (let i = 0; i < 50; i++) {
      await store.incr(`filler-${i}`, 60_000, { limit: 3 });
    }
    assert.equal((await store.incr('target', 60_000, { limit: 3 })).count, 4, 'the counter at its limit survived');
  });

  test('a full store of over-limit counters refuses only the new key', async () => {
    store = createMemoryIncrStore({ maxKeys: 1 });
    await store.incr('a', 60_000, { limit: 0 });
    await assert.rejects(store.incr('b', 60_000, { limit: 0 }), err => err.code === 'STORE_FULL');
    assert.equal((await store.incr('a', 60_000, { limit: 0 })).count, 2);
  });

  test('expired counters are reclaimed to make room', async () => {
    store = createMemoryIncrStore({ maxKeys: 2 });
    await store.incr('a', 1);
    await store.incr('b', 60_000);
    await new Promise(r => setTimeout(r, 5));
    assert.equal((await store.incr('c', 60_000)).count, 1);
    assert.equal((await store.incr('b', 60_000)).count, 2);
  });

  test('validation rejects bad maxKeys', () => {
    assert.throws(() => createMemoryIncrStore({ maxKeys: 0 }), /maxKeys/);
    assert.throws(() => createMemoryIncrStore({ maxKeys: -1 }), /maxKeys/);
    assert.throws(() => createMemoryIncrStore({ maxKeys: 1.5 }), /maxKeys/);
  });

  test('validation rejects bad sweepMs', () => {
    assert.throws(() => createMemoryIncrStore({ sweepMs: 500 }), /sweepMs/);
  });

  test('custom wrap callback is used for validation errors', () => {
    const wrap = msg => new RangeError(`CUSTOM: ${msg}`);
    assert.throws(() => createMemoryIncrStore({ maxKeys: 0 }, wrap), /CUSTOM:/);
    assert.throws(() => createMemoryIncrStore({ sweepMs: 1 }, wrap), /CUSTOM:/);
  });

  test('_size tracks entries', async () => {
    store = createMemoryIncrStore();
    assert.equal(store._size(), 0);
    await store.incr('k1', 60_000);
    assert.equal(store._size(), 1);
  });
});

describe('createRedisIncrStore', () => {
  test('rejects a client without eval', () => {
    assert.throws(() => createRedisIncrStore({ get: () => {} }), /eval/);
  });

  test('incr passes node-redis its options form and returns the parsed result', async () => {
    let capturedArgs;
    // No ioredis surface, so the store treats it as node-redis.
    const fakeClient = {
      eval: async (...args) => {
        capturedArgs = args;
        return [1, 5000];
      },
    };
    const store = createRedisIncrStore(fakeClient, { keyPrefix: 'test:' });
    const res = await store.incr('mykey', 10_000);

    assert.equal(res.count, 1);
    assert.ok(res.expiresAt > Date.now() - 100);
    assert.deepEqual(capturedArgs[1], { keys: ['test:mykey'], arguments: ['10000'] });
  });

  test('incr passes ioredis its positional form', async () => {
    let capturedArgs;
    const fakeClient = {
      // `status` is part of ioredis's surface and selects the positional form.
      status: 'ready',
      eval: async (...args) => {
        capturedArgs = args;
        return [1, 5000];
      },
    };
    const store = createRedisIncrStore(fakeClient, { keyPrefix: 'test:' });
    await store.incr('mykey', 10_000);

    assert.equal(capturedArgs[1], 1, 'numKeys');
    assert.equal(capturedArgs[2], 'test:mykey');
    assert.equal(capturedArgs[3], '10000');
  });

  test('a driver failure is a StoreError by default, never the raw reply', async () => {
    const reply = new Error('ERR something went wrong');
    const store = createRedisIncrStore(
      {
        eval: async () => {
          throw reply;
        },
      },
      {},
      msg => new RangeError(msg),
    );

    await assert.rejects(store.incr('k', 1000), err => {
      assert.equal(err.name, 'StoreError');
      assert.equal(err.code, 'STORE_ERROR');
      assert.equal(err.status, 500);
      assert.equal(err.cause, reply);
      assert.match(err.message, /incr-store\.incr: EVAL failed/);
      return true;
    });
  });

  test('wrapRuntime builds the error for a driver failure', async () => {
    const reply = new Error('boom');
    const store = createRedisIncrStore(
      {
        eval: async () => {
          throw reply;
        },
      },
      { wrapRuntime: (msg, { cause }) => new RangeError(`RUNTIME: ${msg}`, { cause }) },
    );

    await assert.rejects(store.incr('k', 1000), err => {
      assert.ok(err instanceof RangeError);
      assert.match(err.message, /^RUNTIME: incr-store\.incr: EVAL failed/);
      assert.equal(err.cause, reply);
      return true;
    });
  });

  test('handles Upstash string responses', async () => {
    const fakeClient = {
      eval: async () => ['3', '4500'],
    };
    const store = createRedisIncrStore(fakeClient);
    const res = await store.incr('k', 5000);
    assert.equal(res.count, 3);
  });

  test('default keyPrefix is empty string', async () => {
    let capturedKeys;
    const fakeClient = {
      eval: async (_script, options) => {
        capturedKeys = options.keys;
        return [1, 5000];
      },
    };
    const store = createRedisIncrStore(fakeClient);
    await store.incr('raw', 1000);
    assert.deepEqual(capturedKeys, ['raw']);
  });

  test('custom wrap callback for client validation', () => {
    const wrap = msg => new RangeError(`CUSTOM: ${msg}`);
    assert.throws(() => createRedisIncrStore({}, {}, wrap), /CUSTOM:/);
    assert.throws(() => createRedisIncrStore(null, {}, wrap), /CUSTOM: client is required/);
  });
});

describe('incr-store TTL and reply checks', () => {
  const badTtls = [NaN, undefined, '1000', 0, -1, Infinity, null];

  test('memory incr refuses a TTL that is not a positive finite number', async () => {
    const store = createMemoryIncrStore({ maxKeys: 2 });
    try {
      for (const ttl of badTtls) {
        await assert.rejects(store.incr('k', /** @type {any} */ (ttl)), err => {
          assert.equal(err.code, 'STORE_ERROR', `ttl ${String(ttl)}`);
          return true;
        });
      }
      assert.equal(store._size(), 0, 'no entry is created');
    } finally {
      store._stop();
    }
  });

  test('memory incr builds the error with wrapRuntime when given', async () => {
    const store = createMemoryIncrStore({ wrapRuntime: (msg, extra) => new RangeError(`RUNTIME: ${msg}`, extra) });
    try {
      await assert.rejects(store.incr('k', NaN), /^RangeError: RUNTIME: incr-store\.incr: ttlMs must be/);
    } finally {
      store._stop();
    }
  });

  test('redis incr refuses a TTL that is not a positive finite number, before any command', async () => {
    let calls = 0;
    const store = createRedisIncrStore({
      eval: async () => {
        calls += 1;
        return [1, 1000];
      },
    });
    for (const ttl of badTtls) {
      await assert.rejects(store.incr('k', /** @type {any} */ (ttl)), err => {
        assert.equal(err.code, 'STORE_ERROR', `ttl ${String(ttl)}`);
        return true;
      });
    }
    assert.equal(calls, 0);
  });

  test('redis incr refuses a reply that is not [count >= 1, pttl]', async () => {
    for (const reply of [null, 3, '1', ['x', 'y'], [0, 5], [-1, 5], [1.5, 5], []]) {
      const store = createRedisIncrStore(
        { eval: async () => reply },
        { wrapRuntime: (msg, extra) => new RangeError(msg, extra) },
      );
      await assert.rejects(store.incr('k', 1000), err => {
        assert.ok(err instanceof RangeError, `reply ${JSON.stringify(reply)}`);
        assert.match(err.message, /incr-store\.incr: unexpected reply/);
        return true;
      });
    }
  });
});
