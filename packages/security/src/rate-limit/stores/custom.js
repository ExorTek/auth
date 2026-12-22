import { isFunction, isObject } from '@exortek/shared/predicates';

import { invalidArgument } from '../../internal/guards.js';

/**
 * Wrap a user-supplied store into the interface the rate-limit algorithms
 * expect. Validates that the required methods exist so misconfigurations
 * surface at startup, not at the first blocked request.
 *
 * Required methods (all may be async):
 *   - `get(key)`                  → { count, expiresAt } | null
 *   - `incr(key, ttlMs)`          → { count, expiresAt }   (atomic)
 *   - `set(key, count, ttlMs)`    → void
 *   - `delete(key)`               → void
 *
 * Optional:
 *   - `reset(key)`                → void (defaults to `delete`)
 *   - `decr(key)`                 → void — atomic decrement of an existing
 *     key. When provided, `sliding` uses it for race-free rollback of a
 *     rejected request's tentative increment.
 *   - `compareAndSet(key, expected, value, ttlMs)` → boolean — atomic CAS
 *     (`expected: null` = key must not exist). When provided,
 *     `tokenBucket` / `leakyBucket` become race-free under concurrency.
 *
 * The algorithms pass an optional trailing hint to `incr` (`{ limit }`) and
 * to `set`, `decr` and `compareAndSet` (`{ protect }`; `sliding` may add
 * `protectKey`, a second key), marking keys a bounded store should not evict. It is forwarded as is; ignore it if your
 * backend does not evict.
 *
 * Atomicity guarantee: `incr` must be atomic across concurrent callers. On
 * Redis, wrap `INCR + EXPIRE` in a Lua script or MULTI/EXEC. On Mongo, use
 * `findOneAndUpdate` with upsert. Non-atomic implementations race and let
 * requests bypass the limit under load.
 *
 * @param {Partial<import('../index.js').RateLimitStore>} impl
 * @returns {import('../index.js').RateLimitStore}
 */
export function customStore(impl) {
  if (!isObject(impl)) {
    throw invalidArgument('customStore(impl) requires an object with { get, incr, set, delete } methods');
  }

  const required = ['get', 'incr', 'set', 'delete'];
  for (const name of required) {
    if (!isFunction(impl[name])) {
      throw invalidArgument(`customStore: impl.${name} is required and must be a function`);
    }
  }

  const store = {
    get: key => Promise.resolve(impl.get(key)),
    read: key => Promise.resolve(isFunction(impl.read) ? impl.read(key) : impl.get(key)),
    incr: (key, ttlMs, hint) => Promise.resolve(impl.incr(key, ttlMs, hint)),
    set: (key, count, ttlMs, hint) => Promise.resolve(impl.set(key, count, ttlMs, hint)),
    delete: key => Promise.resolve(impl.delete(key)),
    reset: key => Promise.resolve(isFunction(impl.reset) ? impl.reset(key) : impl.delete(key)),
  };
  // Pass the atomic extras through ONLY when the impl provides them — the
  // algorithms feature-detect and fall back otherwise. Wrapping a missing
  // method in a stub would advertise atomicity the backend can't deliver.
  if (isFunction(impl.decr)) {
    store.decr = (key, hint) => Promise.resolve(impl.decr(key, hint));
  }
  if (isFunction(impl.compareAndSet)) {
    store.compareAndSet = (key, expected, value, ttlMs, hint) =>
      Promise.resolve(impl.compareAndSet(key, expected, value, ttlMs, hint)).then(Boolean);
  }
  return store;
}
