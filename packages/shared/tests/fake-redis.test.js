import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '../test-helpers/fake-redis.js';

test('SET options follow the dialect and each rejects the other form', async () => {
  const io = createFakeRedis();
  assert.equal(await io.set('k', 'v', 'PX', 1000, 'NX'), 'OK');
  assert.equal(await io.set('k', 'w', 'PX', 1000, 'NX'), null);
  await assert.rejects(io.set('k', 'w', { PX: 1 }), TypeError);

  const node = createFakeRedis({ dialect: 'node-redis' });
  await node.set('k', 'v', { PX: 1000 });
  await node.set('k', 'w', { KEEPTTL: true });
  assert.equal(await node.get('k'), 'w');
  assert.ok(node.expiry.get('k') > Date.now());
  await assert.rejects(node.set('k', 'w', 'PX', 1), TypeError);
});

test('keys expire, and eval receives keys and args in both dialects', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const echo = ({ keys, args }) => ({ keys, args });
  const io = createFakeRedis({ eval: echo });
  await io.set('k', 'v', 'PX', 10);
  t.mock.timers.tick(11);
  assert.equal(await io.get('k'), null);

  assert.deepEqual(await io.eval('s', 1, 'a', 'b'), { keys: ['a'], args: ['b'] });
  const node = createFakeRedis({ dialect: 'node-redis', eval: echo });
  assert.deepEqual(await node.eval('s', { keys: ['a'], arguments: ['b'] }), { keys: ['a'], args: ['b'] });
});
