import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRedisRegistryStore } from '../src/registry-store.js';

class StoreError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}
const CODE = 'STORE_ERROR';
const binding = { StoreError, storeErrorCode: CODE, defaultKeyPrefix: 'test:' };
const nothing = async () => null;

test('redis: a client of neither driver is refused at construction', () => {
  // The calling convention of `@upstash/redis`: lower-case SET options, which
  // the node-redis form would hand over unread.
  const client = { get: nothing, set: nothing, del: nothing, exists: nothing, scan: nothing, eval: nothing };
  assert.throws(
    () => createRedisRegistryStore(binding, { client }),
    err => err instanceof StoreError && err.code === CODE && /neither ioredis nor node-redis/.test(err.message),
  );
  // A wrapped client can still name its driver.
  assert.doesNotThrow(() => createRedisRegistryStore(binding, { client, dialect: 'node-redis' }));
});

/** An ioredis double with `keyPrefix`: it prefixes every key argument, but not a SCAN pattern. */
function prefixedIoredis(keyPrefix) {
  const data = new Map();
  const p = key => keyPrefix + key;
  const matches = [];
  return {
    data,
    matches,
    status: 'ready',
    options: { keyPrefix },
    async get(key) {
      return data.get(p(key)) ?? null;
    },
    async set(key, value) {
      data.set(p(key), value);
      return 'OK';
    },
    async del(...keys) {
      return keys.flat().filter(key => data.delete(p(key))).length;
    },
    async exists(key) {
      return data.has(p(key)) ? 1 : 0;
    },
    async mget(...keys) {
      return keys.flat().map(key => data.get(p(key)) ?? null);
    },
    async sadd() {
      return 1;
    },
    async srem() {
      return 1;
    },
    async smembers() {
      return [];
    },
    async eval() {
      return 1;
    },
    async scan(cursor, _match, pattern) {
      matches.push(pattern);
      const literal = pattern.slice(0, -1).replace(/\\(.)/g, '$1');
      return ['0', [...data.keys()].filter(key => key.startsWith(literal))];
    },
  };
}

test('redis: deleteAll by metadata finds the keys of an ioredis client with a keyPrefix', async () => {
  const client = prefixedIoredis('app*:');
  const store = createRedisRegistryStore(binding, { client, keyPrefix: 'bl:' });
  const exp = Math.floor(Date.now() / 1000) + 60;
  await store.add('a', exp, { userId: 'u' });
  await store.add('b', exp, { userId: 'v' });
  assert.equal(await store.deleteAll({ userId: 'u' }), 1);
  assert.deepEqual([...client.data.keys()], ['app*:bl:b']);
  // The client's own prefix is glob-escaped like the store's.
  assert.equal(client.matches[0], 'app\\*:bl:*');
});
