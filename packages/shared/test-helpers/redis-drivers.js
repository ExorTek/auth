/**
 * Driver matrix for the live-Redis integration suites.
 *
 * `ioredis` and `node-redis` disagree on two call signatures the stores
 * depend on — Lua (`eval(script, numKeys, ...keys, ...args)` vs
 * `eval(script, { keys, arguments })`) and SET-with-TTL
 * (`set(k, v, 'EX', ttl)` vs `set(k, v, { EX: ttl })`). A suite that only
 * ever runs against one driver cannot see a dialect bug in the other, so
 * every integration suite runs against **both**.
 *
 * Usage:
 *
 *   import { forEachRedisDriver } from '@exortek/shared/test-helpers/redis-drivers';
 *
 *   forEachRedisDriver('session store', ({ test, client, ns }) => {
 *     test('put + get round trip', async () => {
 *       const store = redisStore(client(), { keyPrefix: ns('a') });
 *       …
 *     });
 *   });
 *
 * The suite body is invoked once per installed driver. When `REDIS_URL`
 * is unset (a fresh clone with no Docker) a single skipped placeholder
 * test is registered instead, so `yarn test` stays green.
 *
 * `REDIS_CLUSTER_URL` (one node of a Redis Cluster, e.g.
 * `redis://127.0.0.1:7000`) adds a cluster client of each driver to the
 * matrix: ioredis `Cluster` and node-redis `createCluster`. Keys that are read
 * or deleted together land on different slots there, so a multi-key command
 * that works on one server fails with `CROSSSLOT` on a cluster.
 *
 * Not part of any published bundle — `@exortek/shared` is private, and
 * nothing under `src/` imports this file.
 */

import { test as nodeTest, describe, before, after } from 'node:test';

export const REDIS_URL = process.env.REDIS_URL;
export const REDIS_CLUSTER_URL = process.env.REDIS_CLUSTER_URL;

/**
 * Refresh-token rotation runs one script over the parent, the successor,
 * the family index and the revocation record, which hash to different
 * slots. The stores document it as unsupported on a Redis Cluster.
 */
export const ROTATION_NOT_ON_CLUSTER =
  'refresh rotation is not supported on Redis Cluster (one script over several slots)';

/**
 * @typedef {Object} RedisDriver
 * @property {string} name     Shown in the suite title.
 * @property {'ioredis' | 'node-redis'} dialect
 * @property {boolean} cluster
 * @property {string} url
 * @property {(url: string) => Promise<any>} connect
 * @property {(client: any) => Promise<void>} quit
 * @property {(client: any, pattern: string) => Promise<void>} cleanup
 * @property {Record<string, Function>} raw
 */

/** @type {RedisDriver[]} */
const DRIVERS = [];

/**
 * Delete every key matching `pattern` on one node, key by key (a cluster
 * node refuses a multi-key DEL across slots).
 *
 * @param {any} node   a client bound to one server
 * @param {any} client the client that routes a DEL to the owning node
 * @param {string} pattern
 * @param {'ioredis' | 'node-redis'} dialect
 */
async function deleteMatching(node, client, pattern, dialect) {
  let cursor = '0';
  do {
    const reply =
      dialect === 'ioredis'
        ? await node.scan(cursor, 'MATCH', pattern, 'COUNT', 1000)
        : await node.scan(cursor, { MATCH: pattern, COUNT: 1000 });
    const [next, keys] = dialect === 'ioredis' ? reply : [reply.cursor, reply.keys];
    cursor = String(next);
    for (const key of keys) {
      await client.del(key);
    }
  } while (cursor !== '0');
}

try {
  const { default: IoRedis } = await import('ioredis');
  const raw = {
    get: (c, key) => c.get(key),
    setWithTTL: (c, key, value, ttlMs) => c.set(key, value, 'PX', ttlMs),
    pttl: (c, key) => c.pttl(key),
    exists: (c, key) => c.exists(key),
    sadd: (c, key, ...members) => c.sadd(key, ...members),
    smembers: (c, key) => c.smembers(key),
  };
  if (REDIS_URL) {
    DRIVERS.push({
      name: 'ioredis',
      dialect: 'ioredis',
      cluster: false,
      url: REDIS_URL,
      async connect(url) {
        const client = new IoRedis(url, { lazyConnect: true, maxRetriesPerRequest: 1 });
        await client.connect();
        return client;
      },
      async quit(client) {
        await client.quit();
      },
      cleanup: (client, pattern) => deleteMatching(client, client, pattern, 'ioredis'),
      raw,
    });
  }
  if (REDIS_CLUSTER_URL) {
    DRIVERS.push({
      name: 'ioredis cluster',
      dialect: 'ioredis',
      cluster: true,
      url: REDIS_CLUSTER_URL,
      async connect(url) {
        const { hostname, port } = new URL(url);
        const client = new IoRedis.Cluster([{ host: hostname, port: Number(port) }], {
          lazyConnect: true,
          redisOptions: { maxRetriesPerRequest: 1 },
        });
        await client.connect();
        return client;
      },
      async quit(client) {
        await client.quit();
      },
      async cleanup(client, pattern) {
        for (const node of client.nodes('master')) {
          await deleteMatching(node, client, pattern, 'ioredis');
        }
      },
      raw,
    });
  }
} catch {
  /* peer not installed — skip this leg of the matrix */
}

try {
  const { createClient, createCluster } = await import('redis');
  const raw = {
    get: (c, key) => c.get(key),
    setWithTTL: (c, key, value, ttlMs) => c.set(key, value, { PX: ttlMs }),
    pttl: (c, key) => c.pTTL(key),
    exists: (c, key) => c.exists(key),
    sadd: (c, key, ...members) => c.sAdd(key, members),
    smembers: (c, key) => c.sMembers(key),
  };
  if (REDIS_URL) {
    DRIVERS.push({
      name: 'node-redis',
      dialect: 'node-redis',
      cluster: false,
      url: REDIS_URL,
      async connect(url) {
        const client = createClient({ url });
        await client.connect();
        return client;
      },
      async quit(client) {
        await client.quit();
      },
      cleanup: (client, pattern) => deleteMatching(client, client, pattern, 'node-redis'),
      raw,
    });
  }
  if (REDIS_CLUSTER_URL) {
    DRIVERS.push({
      name: 'node-redis cluster',
      dialect: 'node-redis',
      cluster: true,
      url: REDIS_CLUSTER_URL,
      async connect(url) {
        const client = createCluster({ rootNodes: [{ url }] });
        await client.connect();
        return client;
      },
      async quit(client) {
        await client.close();
      },
      async cleanup(client, pattern) {
        for (const master of client.masters) {
          await deleteMatching(await client.nodeClient(master), client, pattern, 'node-redis');
        }
      },
      raw,
    });
  }
} catch {
  /* peer not installed — skip this leg of the matrix */
}

/** Driver names available in this process. */
export const driverNames = DRIVERS.map(d => d.name);

/**
 * Run `body` once per installed Redis driver, inside its own `describe`.
 *
 * `body` receives:
 *   - `test`     — node:test's `test`, or a variant carrying `todo` (below)
 *   - `client()` — the connected client, lazily created and auto-quit
 *   - `ns(sfx)`  — a key prefix unique to this run + driver + suffix, so
 *                  parallel runs against one server cannot collide
 *   - `raw`      — driver-agnostic raw commands (`get`, `setWithTTL`, `pttl`,
 *                  `exists`, `sadd`, `smembers`) for reaching past the store
 *   - `driver`   — the driver's dialect (`ioredis` / `node-redis`, also on a
 *                  cluster leg), for driver-specific assertions
 *   - `cluster`  — whether this leg talks to a Redis Cluster
 *
 * `options.todo` marks this suite's tests as `todo` for the named drivers —
 * used when a known defect is scheduled for a follow-up commit. A failing
 * `todo` test reports its failure in the log but does not fail the run, so
 * the breakage stays visible without blocking a branch-protected merge.
 *
 * `options.notOnCluster` (or the same per-test option) skips the suite's tests
 * on the cluster legs, with the reason given: for an operation the store
 * documents as unsupported on a Redis Cluster.
 *
 * @param {string} title
 * @param {(ctx: { test: Function, client: () => any, ns: (suffix?: string) => string, driver: string, cluster: boolean }) => void} body
 * @param {{ todo?: string | Record<string, string>, notOnCluster?: string }} [options]
 */
export function forEachRedisDriver(title, body, options = {}) {
  if (!REDIS_URL && !REDIS_CLUSTER_URL) {
    nodeTest(`${title} (skipped — set REDIS_URL to enable)`, { skip: true }, () => {});
    return;
  }
  if (DRIVERS.length === 0) {
    nodeTest(`${title} (skipped — no redis driver installed)`, { skip: true }, () => {});
    return;
  }

  for (const driver of DRIVERS) {
    const todo = resolveTodo(options.todo, driver.dialect);

    describe(`${title} [${driver.name}]`, () => {
      /** @type {any} */
      let connected = null;
      const client = () => {
        if (!connected) {
          throw new Error('client() called before the suite connected');
        }
        return connected;
      };

      const runNs = `test:${process.pid}:${Date.now()}:${driver.name.replace(' ', '-')}:`;
      const ns = (suffix = '') => `${runNs}${suffix}${suffix ? ':' : ''}`;

      // `describe` bodies are collected synchronously, so the connection
      // has to happen in a `before` hook rather than inline.
      before(async () => {
        connected = await driver.connect(driver.url);
      });

      after(async () => {
        if (!connected) {
          return;
        }
        try {
          await driver.cleanup(connected, `${runNs}*`);
        } finally {
          await driver.quit(connected);
          connected = null;
        }
      });

      /**
       * `test(name, fn)` or `test(name, { todo, notOnCluster }, fn)`. A
       * per-test `todo` overrides the suite-level one, so a suite can mark
       * only the cases a known defect actually breaks — the rest keep
       * asserting, and so keep catching regressions.
       *
       * @param {string} name
       * @param {{ todo?: string | Record<string, string>, notOnCluster?: string } | Function} optionsOrFn
       * @param {Function} [maybeFn]
       */
      const test = (name, optionsOrFn, maybeFn) => {
        const isFn = typeof optionsOrFn === 'function';
        const fn = isFn ? optionsOrFn : maybeFn;
        const opts = isFn ? {} : (optionsOrFn ?? {});
        const skip = driver.cluster ? (opts.notOnCluster ?? options.notOnCluster) : undefined;
        if (skip) {
          return nodeTest(name, { skip }, fn);
        }
        const reason = resolveTodo('todo' in opts ? opts.todo : todo, driver.dialect);
        return reason ? nodeTest(name, { todo: reason }, fn) : nodeTest(name, fn);
      };

      // Driver-agnostic raw commands, for suites that need to reach past the
      // store and poke Redis directly (checking a TTL, seeding a stale index
      // entry). Bound to this leg's client so test bodies stay driver-neutral
      // — `raw.sadd(k, m)` rather than `sadd` vs `sAdd`.
      const raw = Object.fromEntries(
        Object.entries(driver.raw).map(([name, fn]) => [name, (...args) => fn(client(), ...args)]),
      );

      body({ test, client, ns, raw, driver: driver.dialect, cluster: driver.cluster });
    });
  }
}

/**
 * `todo` may be a plain string (applies to every driver) or a map of
 * driver name → reason (applies only to the named drivers).
 *
 * @param {string | Record<string, string> | undefined} todo
 * @param {string} driverName
 * @returns {string | undefined}
 */
function resolveTodo(todo, driverName) {
  if (!todo) {
    return undefined;
  }
  return typeof todo === 'string' ? todo : todo[driverName];
}
