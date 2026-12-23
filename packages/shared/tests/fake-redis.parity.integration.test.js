/**
 * Holds the fake Redis of the unit suites to a real server: every scenario
 * runs on the fake and on Redis through each driver, and both must give what
 * Redis gives. Skipped without REDIS_URL.
 */

import assert from 'node:assert/strict';

import { createFakeRedis } from '../test-helpers/fake-redis.js';
import { fakeRedisScenarios, outcome } from '../test-helpers/fake-redis-scenarios.js';
import { forEachRedisDriver } from '../test-helpers/redis-drivers.js';

forEachRedisDriver(
  'fake Redis parity',
  ({ test, client, ns, driver }) => {
    fakeRedisScenarios(/** @type {'ioredis' | 'node-redis'} */ (driver)).forEach(({ title, expected, run }, i) => {
      test(title, async () => {
        const prefix = ns(`parity${i}`);
        const real = await outcome(() => run(client(), suffix => `${prefix}${suffix}`));
        const fake = await outcome(() => run(createFakeRedis({ dialect: driver }), suffix => suffix));
        assert.deepEqual(real, expected, 'Redis');
        assert.deepEqual(fake, real, 'fake');
      });
    });

    test('a spread DEL removes every key with ioredis and only the first with node-redis', async () => {
      const prefix = ns('spread');
      const run = async c => {
        await c.set(`${prefix}a`, '1');
        await c.set(`${prefix}b`, '1');
        return [await outcome(() => c.del(`${prefix}a`, `${prefix}b`)), await c.exists(`${prefix}b`)];
      };
      const real = await run(client());
      assert.deepEqual(await run(createFakeRedis({ dialect: driver })), real);
      await client().del([`${prefix}b`]);
    });
  },
  { notOnCluster: 'the fake models one standalone server, and the scenarios use multi-key commands' },
);
