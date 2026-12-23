import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '@exortek/shared/test-helpers/fake-redis';
import { redisStore } from '../../src/stores/redis.js';

// A node-redis cluster client: it refuses a script over several keys, as
// the keys of one link and its email index hash to different slots.
function clusterClient() {
  const scripts = [];
  const client = createFakeRedis({
    dialect: 'node-redis',
    eval({ keys }) {
      if (keys.length > 1) {
        throw new Error("CROSSSLOT Keys in request don't hash to the same slot");
      }
      scripts.push(keys[0]);
      return 1;
    },
  });
  return Object.assign(client, { scripts, masters: [], nodeClient: async () => client });
}

test('redis store on a cluster: put, list and revoke never send a multi-key command', async () => {
  const client = clusterClient();
  const store = redisStore(client, { keyPrefix: 'ml:' });
  const expiresAt = Date.now() + 60_000;
  await store.put({ id: 'a', email: 'u@x.com', expiresAt });
  await store.put({ id: 'b', email: 'u@x.com', expiresAt });
  assert.ok(client.kv.has('ml:a') && client.kv.has('ml:b'));
  assert.deepEqual([...client.sets.get('ml:e:mlink:u@x.com')].sort(), ['a', 'b']);
  assert.deepEqual((await store.listByEmail('u@x.com')).map(r => r.id).sort(), ['a', 'b']);

  client.scripts.length = 0;
  assert.equal(await store.revokeByEmail('u@x.com'), 2);
  assert.deepEqual(client.scripts.sort(), ['ml:a', 'ml:b']);
});
