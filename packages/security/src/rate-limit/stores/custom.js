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
 *   - `takeToken(key, { capacity, ratePerSec, ttlMs, now, leaky })` →
 *     `{ allowed, tokens }` — refill, spend one token and write the state in
 *     one atomic step. When provided, the bucket algorithms use it instead of
 *     the `get` + `compareAndSet` loop (one call per check, no contention).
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
  // Same object; the loop below proves the required methods are there.
  const source = /** @type {import('../index.js').RateLimitStore} */ (impl);
  for (const name of required) {
    if (!isFunction(/** @type {Record<string, unknown>} */ (impl)[name])) {
      throw invalidArgument(`customStore: impl.${name} is required and must be a function`);
    }
  }

  /** @type {import('../index.js').RateLimitStore} */
  const store = {
    get: key => Promise.resolve(source.get(key)),
    read: key => Promise.resolve(isFunction(source.read) ? source.read(key) : source.get(key)),
    incr: (key, ttlMs, hint) => Promise.resolve(source.incr(key, ttlMs, hint)),
    set: (key, count, ttlMs, hint) => Promise.resolve(source.set(key, count, ttlMs, hint)),
    delete: key => Promise.resolve(source.delete(key)),
    reset: key => Promise.resolve(isFunction(source.reset) ? source.reset(key) : source.delete(key)),
  };
  // Pass the atomic extras through ONLY when the impl provides them — the
  // algorithms feature-detect and fall back otherwise. Wrapping a missing
  // method in a stub would advertise atomicity the backend can't deliver.
  const extras = /** @type {Required<import('../index.js').RateLimitStore>} */ (impl);
  if (isFunction(impl.decr)) {
    store.decr = (key, hint) => Promise.resolve(extras.decr(key, hint));
  }
  if (isFunction(impl.compareAndSet)) {
    store.compareAndSet = (key, expected, value, ttlMs, hint) =>
      Promise.resolve(extras.compareAndSet(key, expected, value, ttlMs, hint)).then(Boolean);
  }
  if (isFunction(impl.takeToken)) {
    store.takeToken = (key, params) => Promise.resolve(extras.takeToken(key, params));
  }
  return store;
}
