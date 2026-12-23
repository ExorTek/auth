/**
 * Shared IncrStore — atomic TTL counter for replay guards and rate
 * limiting. Memory and Redis factories.
 *
 * Interface: `incr(key, ttlMs) → { count, expiresAt }`.
 * First call arms a TTL and returns `{ count: 1 }`; subsequent calls
 * before expiry increment the counter.
 *
 * Consumers: `@exortek/challenge`, `@exortek/magic-link` (rate limiter),
 * `@exortek/oauth2` (server replay guard); `security` reuses `INCR_SCRIPT`.
 */

import { createBoundedMap } from './bounded-map.js';
import { isArray, isInteger } from './predicates.js';
import { assertRedisClient } from './redis-guard.js';
import { evalScript, toPx } from './redis-helpers.js';
import { runStoreOp, STORE_ERROR, StoreError } from './store-error.js';
import { createSweeper } from './sweeper.js';
import { defaultWrap } from './asserts.js';

/**
 * The store error for a call the store cannot serve: built by the binding
 * package's `wrapRuntime`, else a {@link StoreError}.
 *
 * @param {import('./store-error.js').WrapRuntimeFn | undefined} wrapRuntime
 * @param {string} message
 * @returns {Error}
 */
function storeFailure(wrapRuntime, message) {
  const extra = { cause: undefined };
  return wrapRuntime ? wrapRuntime(message, extra) : new StoreError(STORE_ERROR, message);
}

/**
 * A TTL that is not a positive finite number (`NaN`, `undefined`, a string)
 * would arm an entry that never expires, so it is refused on both stores.
 *
 * @param {unknown} ttlMs
 * @param {import('./store-error.js').WrapRuntimeFn | undefined} wrapRuntime
 */
function checkTtl(ttlMs, wrapRuntime) {
  if (typeof ttlMs !== 'number' || !Number.isFinite(ttlMs) || ttlMs <= 0) {
    const shown = typeof ttlMs === 'string' ? `the string ${JSON.stringify(ttlMs)}` : String(ttlMs);
    throw storeFailure(wrapRuntime, `incr-store.incr: ttlMs must be a positive finite number; got ${shown}`);
  }
}

// Memory

/**
 * @typedef {object} MemoryIncrStoreOptions
 * @property {number} [maxKeys=10000]  Hard cap on live keys; incr of a new key throws `StoreFullError` (code `STORE_FULL`) when every slot is live.
 * @property {number} [sweepMs=60000]  Interval for the background TTL sweep.
 * @property {import('./store-error.js').WrapRuntimeFn} [wrapRuntime]  Error factory for a call the store refuses (a bad TTL).
 */

/**
 * @param {MemoryIncrStoreOptions} [options]
 * @param {import('./asserts.js').WrapFn} [wrap]  Error factory for validation.
 * @returns {{ incr: (key: string, ttlMs: number, hint?: { limit?: number }) => Promise<{ count: number, expiresAt: number }>, _size: () => number, _stop: () => void }}
 */
export function createMemoryIncrStore(options = {}, wrap) {
  const fail = wrap ?? defaultWrap;
  const maxKeys = options.maxKeys ?? 10_000;
  const sweepMs = options.sweepMs ?? 60_000;

  if (!isInteger(sweepMs) || sweepMs < 1000) {
    throw fail(`memoryIncrStore.sweepMs must be an integer >= 1000; got ${sweepMs}`);
  }

  // A key without a limit hint is a single-use marker or an unbounded
  // counter: evicting it would reopen a replay window, so it is protected.
  // A key written with `{ limit }` is protected only once its count passes
  // the limit, because only then is it holding a caller back. Eviction under
  // key pressure is best effort: enough filler keys at the same count still
  // push a counter out.
  const map = createBoundedMap(
    {
      maxKeys,
      name: 'memoryIncrStore',
      isExpired: (entry, now) => entry.expiresAt <= now,
      isProtected: entry => entry.limit === undefined || entry.count > entry.limit,
      // Of the evictable counters, drop the least used one first: filler keys
      // written once must not push out a counter that is at its limit.
      score: entry => entry.count,
    },
    fail,
  );
  const sweeper = createSweeper(map.sweep, sweepMs);

  return {
    async incr(key, ttlMs, hint) {
      checkTtl(ttlMs, options.wrapRuntime);
      sweeper.start();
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
    _stop: sweeper.stop,
  };
}

// Redis

/** INCR that anchors the key's TTL to the first increment. Returns `[count, pttl]`. */
export const INCR_SCRIPT = `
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
 * @property {import('./store-error.js').WrapRuntimeFn} [wrapRuntime]  Error factory for EVAL failures.
 */

/**
 * @param {object} client
 * @param {RedisIncrStoreOptions} [options]
 * @param {import('./asserts.js').WrapFn} [wrap]  Error factory for assertRedisClient.
 * @returns {{ incr: (key: string, ttlMs: number) => Promise<{ count: number, expiresAt: number }> }}
 */
export function createRedisIncrStore(client, options = {}, wrap) {
  assertRedisClient(client, ['eval'], wrap ?? defaultWrap);
  const keyPrefix = options.keyPrefix ?? '';
  const k = (/** @type {string} */ key) => `${keyPrefix}${key}`;

  return {
    async incr(key, ttlMs) {
      checkTtl(ttlMs, options.wrapRuntime);
      const raw = await runStoreOp('incr-store.incr: EVAL', options.wrapRuntime, () =>
        evalScript(client, INCR_SCRIPT, [k(key)], [String(toPx(ttlMs))]),
      );
      // The script answers `[count, pttl]`, as numbers or (Upstash) strings.
      // Anything else parsed as a count would be 0 or NaN, which every
      // caller reads as "first use" or "under the limit": refuse it.
      const count = isArray(raw) ? Number(raw[0]) : NaN;
      if (!Number.isSafeInteger(count) || count < 1) {
        throw storeFailure(options.wrapRuntime, 'incr-store.incr: unexpected reply from EVAL, expected [count, pttl]');
      }
      const pttl = Number(/** @type {unknown[]} */ (raw)[1]);
      return { count, expiresAt: Date.now() + (Number.isFinite(pttl) && pttl > 0 ? pttl : ttlMs) };
    },
  };
}
