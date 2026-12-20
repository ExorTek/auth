/**
 * Shared IncrStore — atomic TTL counter for replay guards and rate
 * limiting. Memory and Redis factories.
 *
 * Interface: `incr(key, ttlMs) → { count, expiresAt }`.
 * First call arms a TTL and returns `{ count: 1 }`; subsequent calls
 * before expiry increment the counter.
 *
 * Consumers: `@exortek/challenge`, `@exortek/magic-link` (rate limiter).
 */

import { createBoundedMap } from './bounded-map.js';
import { isFunction, isInteger } from './predicates.js';
import { assertRedisClient } from './redis-guard.js';
import { evalScript } from './redis-helpers.js';

// Memory

/**
 * @typedef {object} MemoryIncrStoreOptions
 * @property {number} [maxKeys=10000]  Hard cap on live keys; incr of a new key throws `StoreFullError` (code `STORE_FULL`) when every slot is live.
 * @property {number} [sweepMs=60000]  Interval for the background TTL sweep.
 */

/**
 * @param {MemoryIncrStoreOptions} [options]
 * @param {(msg: string) => never} [wrap]  Error factory for validation.
 * @returns {{ incr: (key: string, ttlMs: number, hint?: { limit?: number }) => Promise<{ count: number, expiresAt: number }>, _size: () => number, _stop: () => void }}
 */
export function createMemoryIncrStore(options = {}, wrap) {
  const fail =
    wrap ??
    (msg => {
      throw new TypeError(msg);
    });
  const maxKeys = options.maxKeys ?? 10_000;
  const sweepMs = options.sweepMs ?? 60_000;

  if (!isInteger(sweepMs) || sweepMs < 1000) {
    fail(`memoryIncrStore.sweepMs must be an integer >= 1000; got ${sweepMs}`);
  }

  // A key without a limit hint is a single-use marker or an unbounded
  // counter: evicting it would reopen a replay window, so it is protected.
  // A key written with `{ limit }` is protected only once its count passes
  // the limit, because only then is it holding a caller back.
  const map = createBoundedMap(
    {
      maxKeys,
      name: 'memoryIncrStore',
      isExpired: (entry, now) => entry.expiresAt <= now,
      isProtected: entry => entry.limit === undefined || entry.count > entry.limit,
    },
    fail,
  );
  let timer = null;

  function scheduleSweeper() {
    if (timer) {
      return;
    }
    timer = setInterval(map.sweep, sweepMs);
    if (isFunction(timer.unref)) {
      timer.unref();
    }
  }

  return {
    async incr(key, ttlMs, hint) {
      scheduleSweeper();
      const limit = hint?.limit;
      const existing = map.get(key);
      if (existing) {
        existing.count += 1;
        return { count: existing.count, expiresAt: existing.expiresAt };
      }
      const expiresAt = Date.now() + ttlMs;
      map.set(key, { count: 1, expiresAt, limit });
      return { count: 1, expiresAt };
    },

    _size: () => map.size,
    _stop: () => {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}

// Redis

const INCR_SCRIPT = `
local key = KEYS[1]
local ttl = tonumber(ARGV[1])
local count = redis.call('INCR', key)
local pttl
if count == 1 then
  redis.call('PEXPIRE', key, ttl)
  pttl = ttl
else
  pttl = redis.call('PTTL', key)
  if pttl < 0 then
    redis.call('PEXPIRE', key, ttl)
    pttl = ttl
  end
end
return { count, pttl }
`.trim();

/**
 * @typedef {object} RedisIncrStoreOptions
 * @property {string} [keyPrefix='']  Prepended to every key.
 */

/**
 * @param {object} client
 * @param {RedisIncrStoreOptions} [options]
 * @param {(msg: string) => never} [wrap]  Error factory for assertRedisClient.
 * @returns {{ incr: (key: string, ttlMs: number) => Promise<{ count: number, expiresAt: number }> }}
 */
export function createRedisIncrStore(client, options = {}, wrap) {
  assertRedisClient(
    client,
    ['eval'],
    wrap ??
      (msg => {
        throw new TypeError(msg);
      }),
  );
  const keyPrefix = options.keyPrefix ?? '';
  const k = key => `${keyPrefix}${key}`;

  return {
    async incr(key, ttlMs) {
      let raw;
      try {
        raw = await evalScript(client, INCR_SCRIPT, [k(key)], [String(Math.max(1, Math.ceil(ttlMs)))]);
      } catch (err) {
        // Surface driver failures as the binding package's own error rather
        // than letting a raw `ErrorReply` escape — callers branch on
        // `err instanceof <Pkg>Error` and on `err.code`, and a driver error
        // satisfies neither.
        const message = `incr-store.incr: EVAL failed — ${err instanceof Error ? err.message : String(err)}`;
        if (wrap) {
          wrap(message, { cause: err });
        }
        throw err;
      }
      const arr = Array.isArray(raw) ? raw : [raw, ttlMs];
      const count = Number(arr[0]);
      const pttl = Number(arr[1]);
      return { count, expiresAt: Date.now() + (Number.isFinite(pttl) && pttl > 0 ? pttl : ttlMs) };
    },
  };
}
