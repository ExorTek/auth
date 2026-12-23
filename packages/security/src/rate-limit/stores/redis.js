import { INCR_SCRIPT } from '@exortek/shared/incr-store';
import { assertRedisClient } from '@exortek/shared/redis-guard';
import { createRedisHelpers, evalScript } from '@exortek/shared/redis-helpers';
import { isArray, isFunction } from '@exortek/shared/predicates';
import { runStoreOp } from '@exortek/shared/store-error';

import { ErrorCode, SecurityError } from '../../internal/errors.js';
import { invalidArgument } from '../../internal/guards.js';

const storeError = (/** @type {string} */ message, /** @type {{ cause: unknown }} */ extra) =>
  new SecurityError(ErrorCode.STORE_ERROR, message, extra);

// Every command goes through this, so no driver error leaves the store raw.
/**
 * @template T
 * @param {string} label
 * @param {() => Promise<T>} operation
 */
const guard = (label, operation) => runStoreOp(label, storeError, operation);

// Returns the raw stored value + TTL. Do NOT coerce with `tonumber` in
// Lua — `read()` and `get()` share this script, and bucket-algorithm
// state is a compact string like `'4.5|1234567890'` that Lua would
// silently turn into `nil`. The JS wrapper coerces where numeric.
const READ_SCRIPT = `
local key = KEYS[1]
local current = redis.call('GET', key)
if not current then
  return { false, -1 }
end
local ttl = redis.call('PTTL', key)
if ttl < 0 then
  ttl = 0
end
return { current, ttl }
`.trim();

// Exists-guarded DECR: a rollback must never create the key (a plain DECR
// on a missing key would mint a TTL-less `-1` that leaks forever) and
// never take the counter negative.
const DECR_SCRIPT = `
local key = KEYS[1]
if redis.call('EXISTS', key) == 0 then
  return 0
end
local count = redis.call('DECR', key)
if count < 0 then
  redis.call('SET', key, '0', 'KEEPTTL')
  return 0
end
return count
`.trim();

// Compare-and-set for the bucket algorithms' opaque state strings. The
// sentinel below means "key must not exist" — bucket state is always
// '<int>|<int>', so it can never collide with a real value.
const CAS_ABSENT = '__absent__';
const CAS_SCRIPT = `
local key = KEYS[1]
local expected = ARGV[1]
local value = ARGV[2]
local ttl = tonumber(ARGV[3])
local current = redis.call('GET', key)
if expected == '${CAS_ABSENT}' then
  if current then
    return 0
  end
else
  if not current or current ~= expected then
    return 0
  end
end
redis.call('SET', key, value, 'PX', ttl)
return 1
`.trim();

/**
 * Redis-compatible store. Works with any client that exposes:
 *   - `eval` (ioredis positional or node-redis `{ keys, arguments }` form)
 *   - `set(key, value, 'PX', ms)`       → 'OK'
 *   - `del(key)`                        → number
 *
 * Verified compat: `ioredis`, `node-redis` (v4+), `@upstash/redis` (HTTP,
 * works on Cloudflare Workers / Vercel Edge / Deno Deploy).
 *
 * Atomicity:
 *   - `incr` runs a single Lua script that INCR's the key and PEXPIRE's it
 *     only when the key is fresh (count == 1). TTL anchors to the first
 *     increment in the window — correct for fixed / token-bucket.
 *   - `read` runs a Lua script (GET + PTTL) so the snapshot is consistent
 *     even under contention.
 *
 * Optimization: when the client is `ioredis` (detected via `defineCommand`),
 * the scripts are registered once as named commands. Subsequent calls go
 * out as `EVALSHA`, saving the script body on every request.
 *
 * Errors: a failed command rejects with `SecurityError` `STORE_ERROR` (driver
 * error on `cause`), so a limiter check fails rather than letting it through.
 *
 * Namespacing: every key is prefixed with `rl:` by default so this adapter
 * doesn't collide with your application keys. Configurable via `prefix`.
 *
 * @param {object} client                 Redis-compatible client instance.
 * @param {{ prefix?: string }} [options]
 * @returns {import('../index.js').RateLimitStore}
 */
export function redisStore(client, options = {}) {
  const wrap = (/** @type {string} */ msg) => invalidArgument(`redisStore.client: ${msg}`);
  assertRedisClient(client, ['eval', 'set', 'del'], wrap);
  // Duck-typed: ioredis and node-redis share no common type.
  const redis = /** @type {any} */ (client);

  const prefix = options.prefix ?? 'rl:';
  const k = (/** @type {string} */ key) => `${prefix}${key}`;
  const helpers = createRedisHelpers(client, undefined, wrap);

  // ioredis exposes `defineCommand` — cache the scripts once so subsequent
  // calls go out as EVALSHA (saves bandwidth + parse cost per request).
  // We namespace the command names to avoid collision if the same client is
  // shared with another library that also calls defineCommand.
  const useDefined = isFunction(redis.defineCommand);
  if (useDefined) {
    if (typeof redis.exortekRlIncr !== 'function') {
      redis.defineCommand('exortekRlIncr', { numberOfKeys: 1, lua: INCR_SCRIPT });
    }
    if (typeof redis.exortekRlRead !== 'function') {
      redis.defineCommand('exortekRlRead', { numberOfKeys: 1, lua: READ_SCRIPT });
    }
    if (typeof redis.exortekRlDecr !== 'function') {
      redis.defineCommand('exortekRlDecr', { numberOfKeys: 1, lua: DECR_SCRIPT });
    }
    if (typeof redis.exortekRlCas !== 'function') {
      redis.defineCommand('exortekRlCas', { numberOfKeys: 1, lua: CAS_SCRIPT });
    }
  }

  // TTLs are rounded up: Redis rejects a fractional or zero PEXPIRE.
  const toMs = (/** @type {number} */ ttlMs) => Math.max(1, Math.ceil(ttlMs));

  /**
   * @param {string} command  Name registered through `defineCommand`.
   * @param {string} script
   * @param {string} key
   * @param {Array<string | number>} args
   */
  function run(command, script, key, args) {
    if (useDefined) {
      return redis[command](key, ...args);
    }
    return evalScript(client, script, [key], args.map(String), helpers.dialect);
  }

  const runIncr = (/** @type {string} */ key, /** @type {number} */ ttlMs) =>
    guard('redisStore.incr: EVAL', () => run('exortekRlIncr', INCR_SCRIPT, key, [toMs(ttlMs)]));
  const runRead = (/** @type {string} */ key) =>
    guard('redisStore.read: EVAL', () => run('exortekRlRead', READ_SCRIPT, key, []));
  const runDecr = (/** @type {string} */ key) =>
    guard('redisStore.decr: EVAL', () => run('exortekRlDecr', DECR_SCRIPT, key, []));
  /**
   * @param {string} key
   * @param {string} expected
   * @param {string} value
   * @param {number} ttlMs
   */
  const runCas = (key, expected, value, ttlMs) =>
    guard('redisStore.compareAndSet: EVAL', () => run('exortekRlCas', CAS_SCRIPT, key, [expected, value, toMs(ttlMs)]));
  const del = (/** @type {string} */ key) => guard('redisStore.delete: DEL', () => redis.del(k(key)));

  /**
   * @param {unknown} raw
   */
  function parsePair(raw) {
    // Response shape: [count, ttl] but Upstash may return strings.
    // A scalar or an empty array is not a pair: it parses as count NaN.
    const [countRaw, ttlRaw] = isArray(raw) ? raw : [NaN, -1];
    return { count: Number(countRaw), ttl: Number(ttlRaw) };
  }

  return {
    // `get` is called by both numeric callers (sliding, with-ban) and
    // bucket algorithms whose state is an opaque string like
    // `'4.5|1234567890'`. Coerce to `Number` for pure integer values
    // only — anything else passes through as the raw string so the
    // CAS loop in tokenBucket / leakyBucket keeps working.
    async get(key) {
      const raw = await runRead(k(key));
      const [countRaw, ttlRaw] = isArray(raw) ? raw : [raw, -1];
      const ttl = Number(ttlRaw);
      if (countRaw === null || countRaw === undefined || countRaw === false || ttl < 0) {
        return null;
      }
      const count = /^-?\d+$/.test(String(countRaw)) ? Number(countRaw) : countRaw;
      return { count, expiresAt: Date.now() + ttl };
    },

    // `read` is called by fixed / sliding which persist their state as
    // an integer counter (from INCR). Numeric parsing is correct here.
    async read(key) {
      const { count, ttl } = parsePair(await runRead(k(key)));
      if (!Number.isFinite(count) || count <= 0 || ttl < 0) {
        return null;
      }
      return { count, expiresAt: Date.now() + ttl };
    },

    async incr(key, ttlMs) {
      const { count, ttl } = parsePair(await runIncr(k(key), ttlMs));
      // The script always answers [count >= 1, ttl]. Any other reply parsed
      // as a count is 0 or NaN, which every limiter reads as "under the
      // limit": refuse it rather than let the request through.
      if (!Number.isSafeInteger(count) || count < 1) {
        throw storeError('redisStore.incr: unexpected reply from EVAL, expected [count, ttl]', { cause: undefined });
      }
      return { count, expiresAt: Date.now() + (ttl > 0 ? ttl : ttlMs) };
    },

    async set(key, count, ttlMs) {
      // Dispatched per driver: node-redis takes `{ PX }` and silently
      // ignores the ioredis-style positional `'PX', ttl` — storing the key
      // with no expiry, which made every `withBan` ban unenforceable.
      await guard('redisStore.set: SET', () => helpers.setWithTTL(k(key), String(count), ttlMs));
    },

    async decr(key) {
      await runDecr(k(key));
    },

    async compareAndSet(key, expected, value, ttlMs) {
      const raw = await runCas(k(key), expected === null ? CAS_ABSENT : String(expected), String(value), ttlMs);
      return Number(raw) === 1;
    },

    async delete(key) {
      await del(key);
    },

    async reset(key) {
      await del(key);
    },
  };
}
