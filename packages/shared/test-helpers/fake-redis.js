/**
 * One in-memory Redis double for the store unit suites. Lua is not
 * interpreted: a suite that needs `eval` hands in the behaviour it expects,
 * and the real scripts run in the integration suites.
 *
 * Like Redis, every key lives in one keyspace with a type: a string and a set
 * cannot share a name (`WRONGTYPE`), `DEL` / `EXISTS` / expiry treat both
 * alike, and a set whose last member is removed is gone.
 * `fake-redis.parity.integration.test.js` holds the double to a real server.
 *
 * Not part of any published bundle.
 */

const WRONGTYPE = 'WRONGTYPE Operation against a key holding the wrong kind of value';

/**
 * @typedef {{ type: 'string', value: string, expiresAt?: number } | { type: 'set', value: Set<string>, expiresAt?: number }} Entry
 */

/**
 * @param {object} [options]
 * @param {'ioredis' | 'node-redis'} [options.dialect='ioredis']
 *   Method names and `SET` options to mimic. Each dialect throws on the other's
 *   `SET` form: a real node-redis accepts the positional one and silently drops
 *   the TTL, which a test must not do. Multi-key commands follow the driver
 *   too: ioredis flattens every argument, node-redis reads one key or one
 *   array and ignores the rest.
 * @param {(state: { script: string, keys: string[], args: string[], client: any }) => unknown} [options.eval]
 */
export function createFakeRedis({ dialect = 'ioredis', eval: runScript } = {}) {
  const io = dialect === 'ioredis';
  /** @type {Map<string, Entry>} */
  const entries = new Map();

  /**
   * The entry under `key` as a command sees it: an expired key or an empty
   * set does not exist.
   *
   * @param {string} key
   * @returns {Entry | undefined}
   */
  function live(key) {
    const entry = entries.get(key);
    if (!entry) {
      return undefined;
    }
    if (
      (entry.expiresAt !== undefined && entry.expiresAt <= Date.now()) ||
      (entry.type === 'set' && !entry.value.size)
    ) {
      entries.delete(key);
      return undefined;
    }
    return entry;
  }

  /**
   * @param {string} key
   * @param {'string' | 'set'} type
   */
  function typed(key, type) {
    const entry = live(key);
    if (entry && entry.type !== type) {
      throw new Error(WRONGTYPE);
    }
    return entry;
  }

  /**
   * The keys (or members) of a variadic command, read as the driver reads them.
   *
   * @param {unknown[]} args
   * @returns {string[]}
   */
  function variadic(args) {
    return (io ? args.flat() : [args[0]].flat()).map(String);
  }

  function parseSetOptions(rest) {
    if (io) {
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
      return typed(key, 'string')?.value ?? null;
    },
    async set(key, value, ...rest) {
      const { px, nx, keepTtl } = parseSetOptions(rest);
      if (px !== undefined && !(Number.isSafeInteger(px) && px > 0)) {
        throw new Error("ERR invalid expire time in 'set' command");
      }
      const previous = live(key);
      if (nx && previous) {
        return null;
      }
      // SET replaces a key of any type; KEEPTTL keeps whatever expiry it had.
      const expiresAt = px !== undefined ? Date.now() + px : keepTtl ? previous?.expiresAt : undefined;
      entries.set(key, { type: 'string', value: String(value), expiresAt });
      return 'OK';
    },
    async del(...args) {
      let count = 0;
      for (const key of variadic(args)) {
        if (live(key)) {
          entries.delete(key);
          count += 1;
        }
      }
      return count;
    },
    async exists(...args) {
      return variadic(args).filter(key => live(key)).length;
    },
  };

  const setCommands = {
    async sadd(key, ...members) {
      const entry = typed(key, 'set') ?? { type: 'set', value: new Set() };
      entries.set(key, entry);
      let added = 0;
      for (const member of variadic(members)) {
        if (!entry.value.has(member)) {
          entry.value.add(member);
          added += 1;
        }
      }
      return added;
    },
    async srem(key, ...members) {
      const entry = typed(key, 'set');
      if (!entry) {
        return 0;
      }
      const removed = variadic(members).filter(member => entry.value.delete(member)).length;
      live(key);
      return removed;
    },
    async smembers(key) {
      return [...(typed(key, 'set')?.value ?? [])];
    },
    async scard(key) {
      return typed(key, 'set')?.value.size ?? 0;
    },
  };

  /** @param {string[]} keys */
  const mget = keys =>
    keys.map(key => {
      const entry = live(key);
      return entry?.type === 'string' ? entry.value : null;
    });

  // Raw views for the Lua stand-ins the suites hand to `eval`: no expiry on
  // read, no type check, so a stand-in can do exactly what its script does.
  const kv = {
    get: key => (entries.get(key)?.type === 'string' ? entries.get(key).value : undefined),
    has: key => entries.get(key)?.type === 'string',
    set(key, value) {
      entries.set(key, { type: 'string', value: String(value), expiresAt: entries.get(key)?.expiresAt });
      return kv;
    },
    delete: key => kv.has(key) && entries.delete(key),
  };
  const expiry = {
    get: key => entries.get(key)?.expiresAt,
    has: key => entries.get(key)?.expiresAt !== undefined,
    set(key, at) {
      const entry = entries.get(key);
      if (entry) {
        entry.expiresAt = at;
      }
      return expiry;
    },
    delete(key) {
      const entry = entries.get(key);
      const had = entry?.expiresAt !== undefined;
      if (entry) {
        entry.expiresAt = undefined;
      }
      return had;
    },
  };
  const sets = {
    get: key => (entries.get(key)?.type === 'set' ? /** @type {Set<string>} */ (entries.get(key).value) : undefined),
    has: key => entries.get(key)?.type === 'set',
    set(key, members) {
      entries.set(key, { type: 'set', value: members });
      return sets;
    },
    delete: key => sets.has(key) && entries.delete(key),
  };

  const client = { entries, kv, expiry, sets, ...commands };
  if (io) {
    Object.assign(client, setCommands, {
      // How the stores recognise the dialect.
      status: 'ready',
      mget: async (...keys) => mget(keys.flat()),
    });
  } else {
    Object.assign(client, {
      sAdd: setCommands.sadd,
      sRem: setCommands.srem,
      sMembers: setCommands.smembers,
      sCard: setCommands.scard,
      mGet: async keys => mget(keys),
    });
  }
  if (runScript) {
    client.eval = async (script, ...rest) => {
      const [keys, args] = io
        ? [rest.slice(1, 1 + rest[0]), rest.slice(1 + rest[0])]
        : [rest[0].keys, rest[0].arguments];
      return runScript({ script, keys, args, client });
    };
  }
  return client;
}
