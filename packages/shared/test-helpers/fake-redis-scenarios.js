/**
 * Behaviours the fake Redis must share with a real server, with what Redis
 * answers. `fake-redis.test.js` holds the fake to `expected`;
 * `fake-redis.parity.integration.test.js` runs the same scenarios on a real
 * server with each driver and checks both against it.
 *
 * Not part of any published bundle.
 */

const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * @param {'ioredis' | 'node-redis'} dialect
 * @returns {Array<{ title: string, expected: unknown, run: (client: any, key: (suffix: string) => string) => Promise<unknown> }>}
 */
export function fakeRedisScenarios(dialect) {
  const io = dialect === 'ioredis';
  const sadd = (c, k, ...m) => (io ? c.sadd(k, ...m) : c.sAdd(k, m.length === 1 ? m[0] : m));
  const srem = (c, k, m) => (io ? c.srem(k, m) : c.sRem(k, m));
  const smembers = (c, k) => (io ? c.smembers(k) : c.sMembers(k));
  const scard = (c, k) => (io ? c.scard(k) : c.sCard(k));
  const setPx = (c, k, v, px) => (io ? c.set(k, v, 'PX', px) : c.set(k, v, { PX: px }));
  const setKeep = (c, k, v) => (io ? c.set(k, v, 'KEEPTTL') : c.set(k, v, { KEEPTTL: true }));
  const mget = (c, ks) => (io ? c.mget(...ks) : c.mGet(ks));

  return [
    {
      title: 'SADD of the same member twice answers 1 then 0',
      expected: [1, 0],
      run: async (c, k) => [await sadd(c, k('s'), 'm'), await sadd(c, k('s'), 'm')],
    },
    {
      title: 'SADD of several members counts the new ones',
      expected: [2, 1],
      run: async (c, k) => [await sadd(c, k('s'), 'a', 'b'), await sadd(c, k('s'), 'b', 'c')],
    },
    {
      title: 'DEL removes a set key',
      expected: [1, []],
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        return [await c.del(k('s')), await smembers(c, k('s'))];
      },
    },
    {
      title: 'EXISTS sees a set key',
      expected: 1,
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        return c.exists(k('s'));
      },
    },
    {
      title: 'SADD on a string key is WRONGTYPE',
      expected: 'throws WRONGTYPE',
      run: async (c, k) => {
        await c.set(k('x'), 'v');
        return sadd(c, k('x'), 'm');
      },
    },
    {
      title: 'GET on a set key is WRONGTYPE',
      expected: 'throws WRONGTYPE',
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        return c.get(k('s'));
      },
    },
    {
      title: 'SET over a set key replaces it',
      expected: ['v', 'throws WRONGTYPE'],
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        await c.set(k('s'), 'v');
        return [await c.get(k('s')), await outcome(() => smembers(c, k('s')))];
      },
    },
    {
      title: 'SREM of the last member removes the key',
      expected: [1, 0, 0],
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        return [await srem(c, k('s'), 'm'), await scard(c, k('s')), await c.exists(k('s'))];
      },
    },
    {
      title: 'DEL of an array of keys counts them',
      expected: 2,
      run: async (c, k) => {
        await c.set(k('a'), '1');
        await c.set(k('b'), '1');
        return c.del([k('a'), k('b')]);
      },
    },
    {
      title: 'SET PX 0 is refused',
      expected: 'throws ERR',
      run: (c, k) => setPx(c, k('z'), 'v', 0),
    },
    {
      title: 'SET PX 1.5 is refused',
      expected: 'throws ERR',
      run: (c, k) => setPx(c, k('z'), 'v', 1.5),
    },
    {
      title: 'SET KEEPTTL on a missing key creates it',
      expected: 'v',
      run: async (c, k) => {
        await setKeep(c, k('n'), 'v');
        return c.get(k('n'));
      },
    },
    {
      title: 'an expired key is gone for MGET, EXISTS and DEL',
      expected: [[null], 0, 0],
      run: async (c, k) => {
        await setPx(c, k('e'), 'v', 20);
        await sleep(40);
        return [await mget(c, [k('e')]), await c.exists(k('e')), await c.del(k('e'))];
      },
    },
    {
      title: 'SET NX on an expired key succeeds',
      expected: 'OK',
      run: async (c, k) => {
        await setPx(c, k('e'), 'v', 20);
        await sleep(40);
        return io ? c.set(k('e'), 'w', 'PX', 1000, 'NX') : c.set(k('e'), 'w', { PX: 1000, NX: true });
      },
    },
    {
      title: 'SET NX on a set key is refused',
      expected: null,
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        return io ? c.set(k('s'), 'w', 'NX') : c.set(k('s'), 'w', { NX: true });
      },
    },
    {
      title: 'MGET answers nil for a set key',
      expected: [null, 'v'],
      run: async (c, k) => {
        await sadd(c, k('s'), 'm');
        await c.set(k('x'), 'v');
        return mget(c, [k('s'), k('x')]);
      },
    },
    {
      title: 'a number value is stored as its string form',
      expected: '5',
      run: async (c, k) => {
        await c.set(k('num'), io ? 5 : '5');
        return c.get(k('num'));
      },
    },
  ];
}

/**
 * What a scenario step produced, with an error reduced to its first word
 * (`WRONGTYPE`, `ERR`), which is all the two drivers agree on.
 *
 * @param {() => Promise<unknown>} run
 * @returns {Promise<unknown>}
 */
export async function outcome(run) {
  try {
    return await run();
  } catch (err) {
    return `throws ${String(/** @type {Error} */ (err).message).split(' ')[0]}`;
  }
}
