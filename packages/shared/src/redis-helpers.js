/**
 * Redis client-shape compatibility helpers.
 *
 * ioredis and node-redis v4+ expose the same operations under slightly
 * different names and calling conventions. This module creates a
 * normalised adapter so every store in the repo can share a single
 * detection path instead of copy-pasting the same dispatch. A client that
 * is neither is refused: one that reads its `SET` options under other
 * names would drop every TTL and let every `SET NX` claim win.
 *
 * Consumed by `incr-store.js`, `record-store.js` and `registry-store.js`
 * here, and imported directly by the `magic-link`, `oauth2`, `opaque` and
 * `security` stores — so treat this module's surface as shared, not private
 * to `@exortek/shared`.
 */

import { defaultWrap } from './asserts.js';
import { isFunction, isString } from './predicates.js';
import { attemptId } from './random.js';

/**
 * A TTL as Redis takes it: whole milliseconds, at least 1.
 *
 * @param {number} ttlMs
 * @returns {number}
 */
export function toPx(ttlMs) {
  return Math.max(1, Math.ceil(ttlMs));
}

// Methods only node-redis has: its client and cluster expose `sendCommand`
// and camel-cased command names, and its client an `isOpen` flag.
const NODE_REDIS_MARKERS = ['sendCommand', 'mGet', 'sAdd', 'sMembers', 'pTTL', 'getDel'];

/**
 * Which calling convention a client expects for the commands whose
 * signatures differ between drivers — Lua (`eval`) and `SET` with a TTL.
 *
 * Most helpers here can dispatch on a method name (`mget` vs `mGet`), but
 * these two share a name and differ only in how arguments are passed, so
 * they need an explicit answer.
 *
 * A real `ioredis` instance reports `constructor.name === 'EventEmitter'`
 * — it extends EventEmitter and no class name survives to the instance —
 * so a constructor-name probe alone never matches it. Detect on the API
 * surface instead (`scanStream` / the `status` string / `isCluster`), none
 * of which node-redis has, and keep the name check as a fallback for
 * wrapped clients. node-redis is recognised by its own methods. Anything
 * else is `undefined`: neither convention can be assumed for it.
 *
 * @param {any} client
 * @returns {'ioredis' | 'node-redis' | undefined}
 */
export function detectDialect(client) {
  if (!client || typeof client !== 'object') {
    return undefined;
  }
  if (isFunction(client.scanStream) || isString(client.status) || client.isCluster === true) {
    return 'ioredis';
  }
  const name = (client.constructor && client.constructor.name) || '';
  if (name === 'Redis' || name === 'Cluster') {
    return 'ioredis';
  }
  if (typeof client.isOpen === 'boolean' || NODE_REDIS_MARKERS.some(method => isFunction(client[method]))) {
    return 'node-redis';
  }
  return undefined;
}

/**
 * Whether `client` talks to a Redis Cluster: an ioredis `Cluster` or a
 * node-redis `createCluster` client.
 *
 * A cluster refuses a command whose keys hash to different slots
 * (`CROSSSLOT`), and SCAN on it sees one node only. The stores keep their
 * key layout, so on a cluster the helpers read and delete key by key and
 * scan every master.
 *
 * @param {any} client
 * @returns {boolean}
 */
export function isClusterClient(client) {
  if (!client || typeof client !== 'object') {
    return false;
  }
  return (
    client.isCluster === true ||
    (isFunction(client.nodes) && isString(client.status)) ||
    (Array.isArray(client.masters) && isFunction(client.nodeClient))
  );
}

/**
 * Run a Lua script, passing its keys and arguments the way `client`
 * expects.
 *
 * Getting this wrong is silent on node-redis: handed the ioredis
 * positional form it does not throw, it sends `EVAL <script> 0` and the
 * script runs against an empty `KEYS`/`ARGV`.
 *
 * A client of neither driver gets the node-redis form. Stores that build
 * on `createRedisHelpers` refuse such a client up front; one that only runs
 * scripts fails closed, as no other client reads that form.
 *
 * @param {any} client
 * @param {string} script
 * @param {string[]} keys
 * @param {string[]} args
 * @param {'ioredis' | 'node-redis'} [dialect]
 * @returns {Promise<any>}
 */
export function evalScript(client, script, keys, args, dialect = detectDialect(client)) {
  return dialect === 'ioredis'
    ? client.eval(script, keys.length, ...keys, ...args)
    : client.eval(script, { keys, arguments: args });
}

const UNKNOWN_CLIENT =
  'the Redis client is neither ioredis nor node-redis — pass an ioredis (Redis or Cluster) or node-redis (createClient or createCluster) instance';

// A `*`, `?`, `[` or `\` in a prefix would otherwise widen a MATCH pattern
// to keys outside it.
const globEscape = (/** @type {string} */ text) => text.replace(/[*?[\]\\]/g, '\\$&');

// A command a store needs and the client lacks: failing is safer than a
// silent no-op, which would leave an index unwritten or read it as empty.
const missing = (/** @type {string} */ command) => new TypeError(`the Redis client has no ${command}()`);

const GETDEL_SCRIPT = `
local v = redis.call('GET', KEYS[1])
if v then redis.call('DEL', KEYS[1]) end
return v
`;

/**
 * An atomic get-and-delete for single-use redemption: native `GETDEL`
 * (node-redis `getDel`, ioredis `getdel`), else a Lua script
 * through `eval`. `undefined` when the client has neither: a GET followed by
 * DEL would let two concurrent redemptions both read the value.
 *
 * @param {any} client
 * @returns {((key: string) => Promise<string | null>) | undefined}
 */
export function resolveGetDel(client) {
  if (isFunction(client.getdel)) {
    return key => client.getdel(key);
  }
  if (isFunction(client.getDel)) {
    return key => client.getDel(key);
  }
  if (isFunction(client.eval)) {
    return key => evalScript(client, GETDEL_SCRIPT, [key], []);
  }
  return undefined;
}

const EXPIRE_AT_LEAST_SCRIPT = `
local current = redis.call('PTTL', KEYS[1])
if current < tonumber(ARGV[1]) then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
return 1
`;

/**
 * @param {any} client  An ioredis or node-redis client.
 * @param {'ioredis' | 'node-redis'} [dialect]  Override auto-detection for wrapped clients.
 * @param {import('./asserts.js').WrapFn} [wrap]
 *   Builds the caller's typed error when the client is of neither driver.
 * @returns {{
 *   dialect: 'ioredis' | 'node-redis',
 *   cluster: boolean,
 *   mget: (keys: string[]) => Promise<(string|null)[]>,
 *   del: (keys: string[]) => Promise<number>,
 *   sadd: (key: string, member: string) => Promise<any>,
 *   srem: (key: string, member: string) => Promise<any>,
 *   expireAtLeast: (key: string, ttlMs: number) => Promise<void>,
 *   smembers: (key: string) => Promise<string[]>,
 *   scard: (key: string) => Promise<number | null>,
 *   setWithTTL: (key: string, value: string, ttlMs: number) => Promise<void>,
 *   setPlain: (key: string, value: string) => Promise<void>,
 *   setKeepTTL: (key: string, value: string) => Promise<boolean>,
 *   setIfAbsent: (key: string, value: string, ttlMs: number) => Promise<boolean>,
 *   claimOnce: (key: string, ttlMs: number) => Promise<boolean>,
 *   scanPrefix: (prefix: string, count?: number) => AsyncGenerator<string[], void, void>,
 *   parseRecord: (raw: string|object|null) => Record<string, any>|null,
 * }}
 */
export function createRedisHelpers(client, dialect = detectDialect(client), wrap = defaultWrap) {
  if (dialect !== 'ioredis' && dialect !== 'node-redis') {
    throw wrap(UNKNOWN_CLIENT);
  }
  // ioredis puts its `keyPrefix` option in front of every key argument, but
  // not in front of a SCAN pattern, and SCAN returns the keys with it on.
  const clientPrefix = dialect === 'ioredis' && isString(client.options?.keyPrefix) ? client.options.keyPrefix : '';
  const cluster = isClusterClient(client);

  // The clients bound to each master of a cluster, or the client itself.
  async function scanTargets() {
    if (!cluster) {
      return [client];
    }
    if (dialect === 'ioredis') {
      return client.nodes('master');
    }
    return Promise.all(client.masters.map((/** @type {any} */ master) => client.nodeClient(master)));
  }

  return {
    dialect,
    cluster,

    async mget(keys) {
      if (keys.length === 0) {
        return [];
      }
      // The keys read together (a record and its tombstone, the members of
      // an index) live in different slots.
      if (cluster) {
        return Promise.all(keys.map((/** @type {string} */ k) => client.get(k)));
      }
      if (isFunction(client.mget)) {
        return client.mget(...keys);
      }
      if (isFunction(client.mGet)) {
        return client.mGet(keys);
      }
      return Promise.all(keys.map((/** @type {string} */ k) => client.get(k)));
    },

    // Delete `keys`; resolves how many existed.
    async del(keys) {
      if (keys.length === 0) {
        return 0;
      }
      if (cluster) {
        const counts = await Promise.all(keys.map((/** @type {string} */ k) => client.del(k)));
        return counts.reduce((/** @type {number} */ sum, /** @type {any} */ n) => sum + Number(n), 0);
      }
      return Number(await client.del(keys));
    },

    async sadd(key, member) {
      if (isFunction(client.sadd)) {
        return client.sadd(key, member);
      }
      if (isFunction(client.sAdd)) {
        return client.sAdd(key, member);
      }
      throw missing('sadd');
    },

    async srem(key, member) {
      if (isFunction(client.srem)) {
        return client.srem(key, member);
      }
      if (isFunction(client.sRem)) {
        return client.sRem(key, member);
      }
      throw missing('srem');
    },

    // Give `key` a lifetime of at least `ttlMs`, never shortening one it
    // already has. An index set that outlives every record it points at is
    // pure Redis growth, but one that expires early would orphan live records.
    async expireAtLeast(key, ttlMs) {
      const px = toPx(ttlMs);
      if (isFunction(client.eval)) {
        await evalScript(client, EXPIRE_AT_LEAST_SCRIPT, [key], [String(px)], dialect);
        return;
      }
      const pttl = isFunction(client.pttl) ? client.pttl.bind(client) : client.pTTL?.bind(client);
      const pexpire = isFunction(client.pexpire) ? client.pexpire.bind(client) : client.pExpire?.bind(client);
      if (!pttl || !pexpire) {
        throw missing('eval() or pttl() and pexpire');
      }
      const current = await pttl(key);
      if (current < px) {
        await pexpire(key, px);
      }
    },

    // `null` when the client cannot count a set without reading it.
    async scard(key) {
      if (isFunction(client.scard)) {
        return Number(await client.scard(key));
      }
      if (isFunction(client.sCard)) {
        return Number(await client.sCard(key));
      }
      return null;
    },

    async smembers(key) {
      if (isFunction(client.smembers)) {
        return client.smembers(key);
      }
      if (isFunction(client.sMembers)) {
        return client.sMembers(key);
      }
      throw missing('smembers');
    },

    async setWithTTL(key, value, ttlMs) {
      const px = toPx(ttlMs);
      // Must dispatch on the dialect, not on a try/catch: node-redis accepts
      // the ioredis positional form without complaint and simply stores the
      // key with no expiry, so a catch-based fallback never fires and the TTL
      // is silently dropped.
      if (dialect === 'ioredis') {
        await client.set(key, value, 'PX', px);
      } else {
        await client.set(key, value, { PX: px });
      }
    },

    async setPlain(key, value) {
      await client.set(key, value);
    },

    // Overwrite a value but keep whatever expiry the key already has
    // (Redis ≥ 6.0 `SET … KEEPTTL`). A plain SET clears the TTL, so an
    // update to an expiring record would otherwise make it immortal. `XX`
    // writes only over a key that still exists: a key that expired after
    // the caller read it would otherwise come back with no expiry at all.
    // Resolves false when the key was gone and nothing was written.
    async setKeepTTL(key, value) {
      const reply =
        dialect === 'ioredis'
          ? await client.set(key, value, 'KEEPTTL', 'XX')
          : await client.set(key, value, { KEEPTTL: true, XX: true });
      return reply === 'OK';
    },

    // Atomic claim: `SET key value PX ttl NX`. Resolves true when this call
    // created the key, false when it already existed — a cross-process
    // compare-and-set for "only the first caller wins".
    async setIfAbsent(key, value, ttlMs) {
      const px = toPx(ttlMs);
      const reply =
        dialect === 'ioredis'
          ? await client.set(key, value, 'PX', px, 'NX')
          : await client.set(key, value, { PX: px, NX: true });
      return reply === 'OK';
    },

    // A single-use claim that survives a resend: `SET key <attempt id> PX
    // ttl NX`. A client that loses the reply to a dropped connection resends
    // the SET (ioredis does by default); the resent copy finds the key this
    // call already created and gets no reply, which a plain `setIfAbsent`
    // reads as a claim someone else won. One GET then tells this call's own
    // attempt id from another caller's. Use `setIfAbsent` when the value
    // itself matters and two callers may write the same one.
    async claimOnce(key, ttlMs) {
      const px = toPx(ttlMs);
      const id = attemptId();
      const reply =
        dialect === 'ioredis'
          ? await client.set(key, id, 'PX', px, 'NX')
          : await client.set(key, id, { PX: px, NX: true });
      return reply === 'OK' || (await client.get(key)) === id;
    },

    // Every key that starts with `prefix`, one SCAN page at a time, named as
    // the client's other commands take them. On a cluster every master is
    // scanned in turn.
    async *scanPrefix(prefix, count = 100) {
      const pattern = `${globEscape(clientPrefix + prefix)}*`;
      for (const node of await scanTargets()) {
        // Redis cursors are protocol strings. node-redis typed them as
        // numbers through v5 but requires a string from v6 on, so seed a
        // string for both dialects.
        let cursor = '0';
        do {
          const reply =
            dialect === 'ioredis'
              ? await node.scan(cursor, 'MATCH', pattern, 'COUNT', count)
              : await node.scan(cursor, { MATCH: pattern, COUNT: count });
          const [next, keys] = dialect === 'ioredis' ? reply : [reply.cursor, reply.keys];
          cursor = String(next);
          yield keys.map((/** @type {string} */ key) => key.slice(clientPrefix.length));
        } while (cursor !== '0');
      }
    },

    parseRecord(raw) {
      if (!raw) {
        return null;
      }
      try {
        return isString(raw) ? JSON.parse(raw) : /** @type {Record<string, any>} */ (raw);
      } catch {
        return null;
      }
    },
  };
}
