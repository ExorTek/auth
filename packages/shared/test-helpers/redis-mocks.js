/**
 * In-memory Redis client doubles for store unit tests that only need to see
 * which call dialect a store picks (`ioredis` positional PX vs `node-redis`
 * options-object PX) without a live server.
 *
 * Not part of any published bundle — `@exortek/shared` is private, and
 * nothing under `src/` imports this file.
 */

/**
 * ioredis-style string client. The constructor name is forced to `Redis`,
 * which is how the stores detect the dialect.
 *
 * @returns {{ client: any, setCalls: Array<{ key: string, value: string, rest: any[] }> }}
 */
export function createIoredisStringClient() {
  const setCalls = [];
  const client = {
    async set(key, value, ...rest) {
      setCalls.push({ key, value, rest });
    },
    async exists(key) {
      return setCalls.some(c => c.key === key) ? 1 : 0;
    },
    async get(key) {
      const c = setCalls.find(x => x.key === key);
      return c ? c.value : null;
    },
    async del() {},
    async scan() {
      return ['0', []];
    },
    async eval() {},
    async sadd() {
      return 1;
    },
    async srem() {
      return 1;
    },
    async smembers() {
      return [];
    },
  };
  Object.defineProperty(client.constructor, 'name', { value: 'Redis' });
  return { client, setCalls };
}

/**
 * node-redis-style string client (`set(key, value, { PX })`).
 *
 * @returns {{ client: any, setCalls: Array<{ key: string, value: string, opts: any }> }}
 */
export function createNodeRedisStringClient() {
  const setCalls = [];
  class NodeRedisClient {
    // How the stores recognise node-redis.
    isOpen = true;
    async set(key, value, opts) {
      setCalls.push({ key, value, opts });
    }
    async exists(key) {
      return setCalls.some(c => c.key === key) ? 1 : 0;
    }
    async get(key) {
      const c = setCalls.find(x => x.key === key);
      return c ? c.value : null;
    }
    async del() {}
    async scan() {
      return { cursor: 0, keys: [] };
    }
    async eval() {}
    async sAdd() {
      return 1;
    }
    async sRem() {
      return 1;
    }
    async sMembers() {
      return [];
    }
  }
  return { client: new NodeRedisClient(), setCalls };
}

/**
 * Pair of `eval` doubles that record how a store dispatches a Lua call:
 * ioredis `eval(script, numkeys, key, arg)` vs node-redis
 * `eval(script, { keys, arguments })`.
 *
 * @param {{ ioredis: (arg: string) => any, nodeRedis: (arg: string) => any }} replies
 *   build the value each double returns, given the first script argument
 * @returns {{ ioredis: any, nodeRedis: any }}
 */
export function createEvalClients(replies) {
  // A store checks for these up front; only `eval` is under test here.
  const commands = { get() {}, set() {}, del() {}, exists() {}, scan() {} };
  const ioredis = {
    ...commands,
    call: null,
    async eval(_script, numkeys, key, arg) {
      this.call = { numkeys, key, arg };
      return replies.ioredis(arg);
    },
  };
  Object.defineProperty(ioredis.constructor, 'name', { value: 'Redis' });
  class NodeRedisClient {
    // How the stores recognise node-redis.
    isOpen = true;
    call = null;
    async eval(_script, opts) {
      this.call = opts;
      return replies.nodeRedis(opts.arguments[0]);
    }
  }
  return { ioredis, nodeRedis: Object.assign(new NodeRedisClient(), commands) };
}
