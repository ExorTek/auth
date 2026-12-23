import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createRedisHelpers, isClusterClient } from '../src/redis-helpers.js';
import { createRedisRegistryStore } from '../src/registry-store.js';

const crossSlot = async () => {
  throw new Error("CROSSSLOT Keys in request don't hash to the same slot");
};

/** Keys spread over `nodes` masters; a multi-key command fails like a cluster's. */
function cluster(dialect, data, nodeCount = 3) {
  const owner = key => [...key].reduce((sum, c) => sum + c.charCodeAt(0), 0) % nodeCount;
  const node = index => ({
    async scan(cursor, ...rest) {
      const pattern = dialect === 'ioredis' ? rest[1] : rest[0].MATCH;
      const literal = pattern.slice(0, -1).replace(/\\(.)/g, '$1');
      const keys = [...data.keys()].filter(key => owner(key) === index && key.startsWith(literal));
      return dialect === 'ioredis' ? ['0', keys] : { cursor: '0', keys };
    },
  });
  const nodes = Array.from({ length: nodeCount }, (_, i) => node(i));
  const commands = {
    async get(key) {
      return data.get(key) ?? null;
    },
    async set(key, value) {
      data.set(key, value);
      return 'OK';
    },
    async del(...keys) {
      const flat = keys.flat();
      if (flat.length > 1) {
        return crossSlot();
      }
      return data.delete(flat[0]) ? 1 : 0;
    },
    async exists(key) {
      return data.has(key) ? 1 : 0;
    },
    // A cluster-wide SCAN would see one node only.
    async scan() {
      throw new Error('SCAN sent to the cluster client');
    },
    async eval() {
      return 1;
    },
  };
  if (dialect === 'ioredis') {
    return {
      ...commands,
      isCluster: true,
      status: 'ready',
      mget: crossSlot,
      sadd: async () => 1,
      srem: async () => 1,
      smembers: async () => [],
      nodes: role => (role === 'master' ? nodes : []),
    };
  }
  const masters = nodes.map((_, i) => ({ id: String(i) }));
  return {
    ...commands,
    isOpen: true,
    mGet: crossSlot,
    sAdd: async () => 1,
    sRem: async () => 1,
    sMembers: async () => [],
    masters,
    nodeClient: async master => nodes[Number(master.id)],
  };
}

for (const dialect of ['ioredis', 'node-redis']) {
  test(`${dialect} cluster: recognised, read and deleted key by key`, async () => {
    const data = new Map([
      ['a', '1'],
      ['b', '2'],
    ]);
    const client = cluster(dialect, data);
    assert.equal(isClusterClient(client), true);
    const helpers = createRedisHelpers(client);
    assert.equal(helpers.cluster, true);
    assert.deepEqual(await helpers.mget(['a', 'b', 'c']), ['1', '2', null]);
    assert.equal(await helpers.del(['a', 'b', 'c']), 2);
    assert.equal(data.size, 0);
  });

  test(`${dialect} cluster: deleteAll by metadata scans every master`, async () => {
    const data = new Map();
    const client = cluster(dialect, data);
    const store = createRedisRegistryStore(
      { StoreError: Error, storeErrorCode: 'STORE_ERROR', defaultKeyPrefix: 'bl:' },
      { client },
    );
    const exp = Math.floor(Date.now() / 1000) + 60;
    for (let i = 0; i < 12; i++) {
      await store.add(`t${i}`, exp, { userId: i % 2 ? 'u' : 'v' });
    }
    assert.equal(await store.deleteAll({ userId: 'u' }), 6);
    assert.equal(data.size, 6);
  });
}

test('a standalone client is not a cluster', () => {
  assert.equal(isClusterClient({ status: 'ready', get() {} }), false);
  assert.equal(isClusterClient({ isOpen: true, get() {} }), false);
  assert.equal(createRedisHelpers({ isOpen: true }).cluster, false);
});
