import { fixed } from './algorithms/fixed.js';
import { sliding } from './algorithms/sliding.js';
import { tokenBucket } from './algorithms/token-bucket.js';
import { leakyBucket } from './algorithms/leaky-bucket.js';
import { multi } from './multi.js';
import { memoryStore } from './stores/memory.js';
import { customStore } from './stores/custom.js';
import { redisStore } from './stores/redis.js';
import { withBan } from './with-ban.js';
import { presets } from './presets.js';

/**
 * A store entry snapshot returned by `get` / `read` / `incr`.
 *
 * @typedef {object} StoreEntry
 * @property {number} count       Current counter value for the key.
 * @property {number} expiresAt   Absolute unix-ms timestamp when the key
 *                                stops being valid.
 */

/**
 * The store contract every rate-limit backend must satisfy.
 *
 * All methods are async. `incr` must be atomic across concurrent callers —
 * the algorithm layer relies on that guarantee.
 *
 * @typedef {object} RateLimitStore
 * @property {(key: string) => Promise<StoreEntry | null>} get
 *   Fetch current state. May refresh LRU position on stores that maintain one.
 * @property {(key: string) => Promise<StoreEntry | null>} read
 *   Non-mutating snapshot — does NOT refresh LRU / activity state.
 * @property {(key: string, ttlMs: number, hint?: { limit?: number }) => Promise<StoreEntry>} incr
 *   Atomically increment (or create) the key and return the new state.
 *   `hint.limit` is the limit the counter is checked against; a bounded
 *   store may use it to keep a counter that has reached it from being
 *   evicted. `limit: 0` marks a counter that must always be kept.
 *   Stores that do not need it ignore it.
 * @property {(key: string, count: number, ttlMs: number, hint?: { protect?: boolean, protectKey?: string }) => Promise<void>} set
 *   Overwrite (or create) the key with an explicit count and TTL.
 *   `hint.protect` marks a key that must not be evicted (an active ban).
 * @property {(key: string) => Promise<void>} delete
 * @property {(key: string) => Promise<void>} reset
 * @property {(key: string, hint?: { protect?: boolean, protectKey?: string }) => Promise<void>} [decr]
 *   Optional: atomically decrement an existing key (no-op when absent;
 *   never creates the key). `sliding` uses this to roll back its
 *   tentative increment on rejection without racing concurrent `incr`s —
 *   stores that omit it fall back to a read-modify-write rollback.
 *   `hint.protect` marks the key as throttled so a bounded store does not
 *   evict it (also passed to the `set` fallback). `hint.protectKey` names a
 *   second existing key (the previous window) to keep as well, without
 *   changing its count or TTL. Stores may ignore both.
 * @property {(key: string, expected: string | null, value: string | number, ttlMs: number, hint?: { protect?: boolean }) => Promise<boolean>} [compareAndSet]
 *   Optional: atomically write `value` only if the key's current stored
 *   count equals `expected` (`null` = key must not exist). Returns
 *   `true` when the write happened. `tokenBucket` / `leakyBucket` use
 *   this as a CAS so concurrent requests can't double-spend a token —
 *   stores that omit it fall back to last-writer-wins `set`.
 * @property {(key: string, params: TakeTokenParams) => Promise<TakeTokenResult>} [takeToken]
 *   Optional: refill, spend one token and write the bucket state in one
 *   atomic step. `tokenBucket` / `leakyBucket` use it when present, so any
 *   number of concurrent checks on one key cost one store call each and
 *   none is denied while tokens remain. Without it they fall back to a
 *   `get` + `compareAndSet` loop.
 */

/**
 * @typedef {object} TakeTokenParams
 * @property {number} capacity    Bucket size in tokens.
 * @property {number} ratePerSec  Refill (token bucket) or leak (leaky bucket) rate per second.
 * @property {number} ttlMs       Expiry of the written state.
 * @property {number} now         Current unix-ms time, from the caller.
 * @property {boolean} leaky      The state stores the fill level (`capacity - tokens`) instead of the tokens.
 */

/**
 * @typedef {object} TakeTokenResult
 * @property {boolean} allowed  A token was spent.
 * @property {number} tokens    Tokens left after the spend (allowed) or available now (denied); may be fractional.
 */

/**
 * @typedef {object} CheckInput
 * @property {string} key
 */

/**
 * @typedef {object} LimiterResult
 * @property {boolean} allowed
 * @property {number}  remaining
 * @property {number} [limit]   Requests (or bucket capacity) allowed per `window`.
 * @property {number} [window]  Quota window in seconds.
 * @property {Date | null} reset
 * @property {number | null} retryAfter
 */

/**
 * A composable limiter. Every algorithm and `multi()` returns this shape.
 *
 * @typedef {object} Limiter
 * @property {(input: CheckInput) => Promise<LimiterResult>} check
 * @property {(input: CheckInput) => Promise<void>} [reset]
 *   Forget the key's hits, as after a correct password: every algorithm,
 *   `multi()` (each layer) and `withBan()` (also its violations and ban).
 * @property {(input: CheckInput) => Promise<void>} [refund]
 *   Give back the key's latest hit (`fixed`, `sliding`, and `multi()` /
 *   `withBan()` over them), for a request that should not have counted.
 * @property {string} [namespace]  Key prefix (`<name>:`) this limiter writes under; empty with `name: false`.
 */

/**
 * @typedef {object} WindowLimiterConfig
 * @property {number} requests
 * @property {string | number} window Duration string ('1m', '30s') or ms.
 * @property {RateLimitStore} store
 * @property {string | false} [name]  Key namespace. Default: derived from the config, so limiters
 *   with different settings on one store never share counters. Set it to keep two identical
 *   limiters apart; `false` restores the unprefixed legacy keys.
 */

/**
 * @typedef {object} BucketLimiterConfig
 * @property {number} capacity
 * @property {number} [refillRate] Token-bucket only: tokens/second refill.
 * @property {number} [leakRate]   Leaky-bucket only: leak rate in req/sec.
 * @property {RateLimitStore} store
 * @property {string | false} [name]  Key namespace; see {@link WindowLimiterConfig}.
 */

/**
 * Public rate-limit surface.
 *
 * Algorithms:
 *   - `fixed({ requests, window, store })`         cheap, boundary bursts OK
 *   - `sliding({ requests, window, store })`       interpolated, recommended default
 *   - `tokenBucket({ capacity, refillRate, store })`   controlled burst
 *   - `leakyBucket({ capacity, leakRate, store })`     same policy as tokenBucket, as a fill level
 *   - `multi({ limiters })`                        layered quotas (AND)
 *   - `presets.login({ store })`                   5 attempts per 15 minutes
 *
 * Stores:
 *   - `stores.memory({ maxKeys, sweepMs })`        in-process, single node
 *   - `stores.custom(impl)`                        bring-your-own backend
 *   - `stores.redis(client, { prefix })`           ioredis / node-redis
 */
export const rateLimit = {
  fixed,
  sliding,
  tokenBucket,
  leakyBucket,
  multi,
  withBan,
  presets,
  stores: {
    memory: memoryStore,
    custom: customStore,
    redis: redisStore,
  },
};

export { fixed, sliding, tokenBucket, leakyBucket, multi, withBan, presets };
export { memoryStore, customStore, redisStore };
