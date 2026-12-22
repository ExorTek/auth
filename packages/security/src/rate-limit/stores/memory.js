/**
 * In-process memory store for rate-limit counters.
 *
 * Not cluster-safe: every worker/process/container has its own counters, so
 * the effective limit becomes `configured × replicas`. Use for dev, single-
 * node deploys, sticky-session behind an LB, tests, and background jobs.
 * For multi-process production, use the Redis adapter or a custom store.
 *
 * Capacity: built on the shared bounded map. When `maxKeys` is reached,
 * expired keys are reclaimed first, then the least-recently-used key that
 * is NOT protected is evicted. A key is protected while it is holding a
 * caller back: an active ban (`set` with `{ protect: true }`), a counter
 * past its limit (`incr` with `{ limit }`), a throttled sliding window
 * (`decr` with `{ protect: true }`, plus the previous window named by
 * `protectKey`) or an exhausted bucket
 * (`compareAndSet` with `{ protect: true }`). When every key is protected
 * only the new key is refused, with a `StoreFullError` (`code:
 * 'STORE_FULL'`); existing keys keep working. Callers who write without a
 * hint get plain LRU eviction. Attacker-chosen keys at scale still need a
 * shared store such as Redis.
 *
 * LRU order: every `get` / `incr` / `set` on an existing key moves it to
 * the newest position. `read` is intentionally NOT refreshing, since it's
 * an introspection call and must not shift eviction order.
 *
 * TTL: expired entries are removed lazily on read. A `setInterval` sweep
 * (unref'd so it never blocks process exit) also purges stale keys so
 * memory doesn't drift up for one-shot IPs.
 *
 * All operations are synchronous but returned as resolved Promises so the
 * store interface stays uniform with Redis / custom backends.
 *
 * @param {{ maxKeys?: number, sweepMs?: number }} [options]
 * @returns {import('../index.js').RateLimitStore & { _size: () => number, _stop: () => void }}
 */
import { createBoundedMap } from '@exortek/shared/bounded-map';
import { isFunction, isNumber } from '@exortek/shared/predicates';

import { invalidArgument } from '../../internal/guards.js';

export function memoryStore(options = {}) {
  const maxKeys = options.maxKeys ?? 10_000;
  const sweepMs = options.sweepMs ?? 60_000;

  if (!Number.isInteger(maxKeys) || maxKeys < 1) {
    throw invalidArgument(`memoryStore: maxKeys must be a positive integer; got ${maxKeys}`);
  }
  if (!Number.isInteger(sweepMs) || sweepMs < 1000) {
    throw invalidArgument(`memoryStore: sweepMs must be an integer >= 1000; got ${sweepMs}`);
  }

  // maxKeys validation is above; the bounded map re-checks it too.
  const map = createBoundedMap({
    maxKeys,
    name: 'rateLimit.memoryStore',
    isExpired: (entry, t) => entry.expiresAt <= t,
    isProtected: entry => entry.protect === true || (entry.limit !== undefined && entry.count > entry.limit),
  });
  let timer = null;

  const now = () => Date.now();

  function scheduleSweeper() {
    if (timer) {
      return;
    }
    timer = setInterval(map.sweep, sweepMs);
    if (isFunction(timer.unref)) {
      timer.unref();
    }
  }

  // Non-mutating fetch. Used by `read` and by any internal path that must
  // not disturb LRU order. The map drops an expired entry on its own.
  function peekFresh(key) {
    return map.get(key) ?? null;
  }

  // Move to the newest position. Deleting first frees a slot, so the
  // re-insert can never be refused.
  function refresh(key, entry) {
    map.delete(key);
    map.set(key, entry);
  }

  // Fetch + move to newest position. Used by `get` and `incr` — any activity
  // on a key marks it recently-used so eviction doesn't clip a hot caller.
  function touchFresh(key) {
    const entry = peekFresh(key);
    if (!entry) {
      return null;
    }
    refresh(key, entry);
    return entry;
  }

  // Protect a second key without touching its count, TTL or LRU position.
  function protectExisting(key) {
    const entry = key === undefined ? null : peekFresh(key);
    if (entry) {
      entry.protect = true;
    }
  }

  return {
    async get(key) {
      const entry = touchFresh(key);
      return entry ? { count: entry.count, expiresAt: entry.expiresAt } : null;
    },

    // Non-mutating read: does NOT refresh LRU position. Use for
    // introspection (e.g. "status" endpoints) where observing a counter
    // shouldn't keep it alive.
    async read(key) {
      const entry = peekFresh(key);
      return entry ? { count: entry.count, expiresAt: entry.expiresAt } : null;
    },

    async incr(key, ttlMs, hint) {
      scheduleSweeper();
      const t = now();
      const existing = peekFresh(key);
      if (existing) {
        existing.count += 1;
        refresh(key, existing);
        return { count: existing.count, expiresAt: existing.expiresAt };
      }
      const expiresAt = t + ttlMs;
      map.set(key, { count: 1, expiresAt, limit: hint?.limit });
      return { count: 1, expiresAt };
    },

    async set(key, count, ttlMs, hint) {
      scheduleSweeper();
      // Delete first so an overwrite moves to newest — same LRU rule as
      // `incr`. The slot it frees makes the re-insert infallible.
      map.delete(key);
      map.set(key, { count, expiresAt: now() + ttlMs, protect: hint?.protect === true });
      protectExisting(hint?.protectKey);
    },

    // Atomic decrement of an existing key — used by `sliding` to roll back
    // its tentative increment on rejection. Never creates the key, never
    // drops the count below zero, and (unlike incr) does NOT refresh the
    // LRU position: a rollback isn't fresh activity. Single-threaded JS
    // makes the read-modify-write here atomic by construction.
    async decr(key, hint) {
      protectExisting(hint?.protectKey);
      const entry = peekFresh(key);
      if (entry && isNumber(entry.count) && entry.count > 0) {
        entry.count -= 1;
        if (hint?.protect === true) {
          entry.protect = true;
        }
      }
    },

    // Compare-and-set for the bucket algorithms' opaque state strings.
    // `expected === null` means "key must not exist". Counts are compared
    // as strings so numeric and string state round-trip identically.
    // Atomic by construction (no await between read and write).
    async compareAndSet(key, expected, value, ttlMs, hint) {
      scheduleSweeper();
      const entry = peekFresh(key);
      const current = entry ? String(entry.count) : null;
      if (current !== (expected === null ? null : String(expected))) {
        return false;
      }
      // Same LRU refresh rule as incr — a successful write is activity.
      map.delete(key);
      map.set(key, { count: value, expiresAt: now() + ttlMs, protect: hint?.protect === true });
      return true;
    },

    async delete(key) {
      map.delete(key);
    },

    async reset(key) {
      map.delete(key);
    },

    // Test/inspection helpers, not part of the public interface.
    _size: () => map.size,
    _stop: () => {
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
    },
  };
}
