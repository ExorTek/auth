import { test } from 'node:test';
import assert from 'node:assert/strict';

import { createFakeRedis } from '../test-helpers/fake-redis.js';
import { fakeRedisScenarios, outcome } from '../test-helpers/fake-redis-scenarios.js';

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

for (const dialect of ['ioredis', 'node-redis']) {
  for (const { title, expected, run } of fakeRedisScenarios(dialect)) {
    test(`[${dialect}] ${title}`, async () => {
      const fake = createFakeRedis({ dialect });
      assert.deepEqual(await outcome(() => run(fake, suffix => suffix)), expected);
    });
  }
}

test('node-redis reads one key or one array: a spread DEL removes only the first key', async () => {
  const node = createFakeRedis({ dialect: 'node-redis' });
  await node.set('a', '1');
  await node.set('b', '1');
  assert.equal(await node.del('a', 'b'), 1);
  assert.equal(await node.exists('b'), 1);
  const io = createFakeRedis();
  await io.set('a', '1');
  await io.set('b', '1');
  assert.equal(await io.del('a', 'b'), 2);
});

test('a set expires with its key', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 1000 });
  const io = createFakeRedis();
  await io.sadd('s', 'm');
  io.expiry.set('s', Date.now() + 10);
  t.mock.timers.tick(11);
  assert.deepEqual(await io.smembers('s'), []);
  assert.equal(await io.exists('s'), 0);
});
