import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createRedisHelpers } from '../src/redis-helpers.js';
import { createFakeRedis } from '../test-helpers/fake-redis.js';

/** Records SET calls; `existing` keys make an NX set fail like Redis does. */
function recorder(extra = {}, existing = new Set()) {
  const calls = [];
  return {
    calls,
    client: {
      async set(key, value, ...opts) {
        calls.push(opts);
        const nx = opts.includes('NX') || opts[0]?.NX === true;
        if (nx && existing.has(key)) {
          return null;
        }
        existing.add(key);
        return 'OK';
      },
      ...extra,
    },
  };
}

test('setIfAbsent dispatches NX per dialect and reports who won', async () => {
  const io = recorder({ status: 'ready' });
  const ioHelpers = createRedisHelpers(io.client);
  assert.equal(await ioHelpers.setIfAbsent('k', '1', 1000), true);
  assert.equal(await ioHelpers.setIfAbsent('k', '1', 1000), false);
  assert.deepEqual(io.calls[0], ['PX', 1000, 'NX']);

  const nr = recorder({ isOpen: true });
  const nrHelpers = createRedisHelpers(nr.client);
  assert.equal(await nrHelpers.setIfAbsent('k', '1', 1000), true);
  assert.equal(await nrHelpers.setIfAbsent('k', '1', 1000), false);
  assert.deepEqual(nr.calls[0], [{ PX: 1000, NX: true }]);
});

test('claimOnce still reports the win when a lost reply makes the client resend the SET', async () => {
  for (const dialect of ['ioredis', 'node-redis']) {
    const client = createFakeRedis({ dialect });
    const set = client.set;
    // The first SET ran on the server; only the resent copy's reply arrives.
    client.set = async (...args) => {
      await set(...args);
      return set(...args);
    };
    const helpers = createRedisHelpers(client, dialect);
    assert.equal(await helpers.claimOnce('k', 1000), true, dialect);
    assert.equal(await helpers.claimOnce('k', 1000), false, dialect);
    assert.ok(client.expiry.get('k') > Date.now(), `${dialect}: the claim keeps its TTL`);
  }
});

test('setKeepTTL dispatches KEEPTTL XX per dialect', async () => {
  const io = recorder({ status: 'ready' });
  assert.equal(await createRedisHelpers(io.client).setKeepTTL('k', 'v'), true);
  assert.deepEqual(io.calls[0], ['KEEPTTL', 'XX']);

  const nr = recorder({ isOpen: true });
  assert.equal(await createRedisHelpers(nr.client).setKeepTTL('k', 'v'), true);
  assert.deepEqual(nr.calls[0], [{ KEEPTTL: true, XX: true }]);
});

test('setKeepTTL reports a key that was gone', async () => {
  const client = { status: 'ready', set: async () => null };
  assert.equal(await createRedisHelpers(client).setKeepTTL('k', 'v'), false);
});

// A client that reads its SET options under other names (`@upstash/redis`
// takes lower-case `px` / `nx`) would silently drop every TTL and let every
// `SET NX` claim win. Only the two drivers the stores are tested against are
// accepted.
test('createRedisHelpers refuses a client that is neither ioredis nor node-redis', () => {
  const upstashShaped = {
    async get() {},
    async set() {},
    async del() {},
    async mget() {},
    async sadd() {},
    async eval() {},
  };
  const wrap = message => new RangeError(message);
  assert.throws(() => createRedisHelpers(upstashShaped, undefined, wrap), {
    name: 'RangeError',
    message: /neither ioredis nor node-redis/,
  });
  assert.throws(() => createRedisHelpers(upstashShaped), TypeError);
});

test('createRedisHelpers recognises both drivers and an explicit dialect', () => {
  const nodeRedis = { async set() {}, async get() {}, async sendCommand() {}, isOpen: true };
  assert.equal(createRedisHelpers(nodeRedis).dialect, 'node-redis');
  assert.equal(createRedisHelpers({ async set() {}, status: 'ready' }).dialect, 'ioredis');
  assert.equal(createRedisHelpers({ async set() {} }, 'ioredis').dialect, 'ioredis');
});
