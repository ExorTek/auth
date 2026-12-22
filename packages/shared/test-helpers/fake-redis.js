/**
 * One in-memory Redis double for the store unit suites. Lua is not
 * interpreted: a suite that needs `eval` hands in the behaviour it expects,
 * and the real scripts run in the integration suites.
 *
 * Not part of any published bundle.
 */

/**
 * @param {object} [options]
 * @param {'ioredis' | 'node-redis'} [options.dialect='ioredis']
 *   Method names and `SET` options to mimic. Each dialect throws on the other's
 *   `SET` form: a real node-redis accepts the positional one and silently drops
 *   the TTL, which a test must not do.
 * @param {(state: { script: string, keys: string[], args: string[], client: any }) => unknown} [options.eval]
 */
export function createFakeRedis({ dialect = 'ioredis', eval: runScript } = {}) {
  /** @type {Map<string, string>} */
  const kv = new Map();
  /** @type {Map<string, number>} key → ms epoch */
  const expiry = new Map();
  /** @type {Map<string, Set<string>>} */
  const sets = new Map();

  function read(key) {
    if (expiry.get(key) <= Date.now()) {
      kv.delete(key);
      expiry.delete(key);
    }
    return kv.get(key) ?? null;
  }

  function parseSetOptions(rest) {
    if (dialect === 'ioredis') {
      if (typeof rest[0] === 'object') {
        throw new TypeError('ioredis takes positional SET arguments');
      }
      return {
        px: rest[0] === 'PX' ? Number(rest[1]) : undefined,
        nx: rest.includes('NX'),
        keepTtl: rest.includes('KEEPTTL'),
      };
    }
    if (typeof rest[0] === 'string') {
      throw new TypeError('node-redis takes a SET options object');
    }
    const options = rest[0] ?? {};
    return { px: options.PX, nx: options.NX === true, keepTtl: options.KEEPTTL === true };
  }

  const commands = {
    async get(key) {
      return read(key);
    },
    async set(key, value, ...rest) {
      const { px, nx, keepTtl } = parseSetOptions(rest);
      if (nx && read(key) !== null) {
        return null;
      }
      kv.set(key, value);
      if (px !== undefined) {
        expiry.set(key, Date.now() + px);
      } else if (!keepTtl) {
        expiry.delete(key);
      }
      return 'OK';
    },
    async del(key) {
      expiry.delete(key);
      return kv.delete(key) ? 1 : 0;
    },
    async exists(key) {
      return read(key) === null ? 0 : 1;
    },
  };

  const setCommands = {
    async sadd(key, member) {
      sets.set(key, (sets.get(key) ?? new Set()).add(member));
      return 1;
    },
    async srem(key, member) {
      return sets.get(key)?.delete(member) ? 1 : 0;
    },
    async smembers(key) {
      return [...(sets.get(key) ?? [])];
    },
    async scard(key) {
      return sets.get(key)?.size ?? 0;
    },
  };

  const client = { kv, expiry, sets, ...commands };
  if (dialect === 'ioredis') {
    Object.assign(client, setCommands, {
      // How the stores recognise the dialect.
      status: 'ready',
      mget: async (...keys) => keys.map(read),
    });
  } else {
    Object.assign(client, {
      sAdd: setCommands.sadd,
      sRem: setCommands.srem,
      sMembers: setCommands.smembers,
      sCard: setCommands.scard,
      mGet: async keys => keys.map(read),
    });
  }
  if (runScript) {
    client.eval = async (script, ...rest) => {
      const [keys, args] =
        dialect === 'ioredis'
          ? [rest.slice(1, 1 + rest[0]), rest.slice(1 + rest[0])]
          : [rest[0].keys, rest[0].arguments];
      return runScript({ script, keys, args, client });
    };
  }
  return client;
}
