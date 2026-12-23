import { isFunction } from '@exortek/shared/predicates';

import { assertKey } from '../options.js';
import { spendToken } from './bucket-state.js';

/**
 * The one bucket implementation behind `tokenBucket` and `leakyBucket`. A fill
 * level is `capacity - tokens`, so the two admit and deny the same requests;
 * `kind` only picks how the state is stored.
 *
 * State is one compact string per key (see `bucket-state.js`). Tokens are
 * recomputed from the elapsed time — no background timer needed.
 *
 * When the store exposes the optional atomic `takeToken` (the bundled memory
 * and Redis stores both do), each check is one store call: refill, spend and
 * write happen in one step, so concurrent checks neither double-spend nor
 * deny while tokens remain. Otherwise this reads the state, recomputes, and
 * writes it back: as a CAS retried on contention when the store has
 * `compareAndSet`, else as a last-writer-wins `set`, which can race.
 *
 * @param {{
 *   kind: 'tokenBucket' | 'leakyBucket',
 *   capacity: number,
 *   ratePerSec: number,
 *   store: import('../index.js').RateLimitStore,
 *   ns: string,
 * }} config
 * @returns {import('../index.js').Limiter}
 */
export function createBucketLimiter({ kind, capacity, ratePerSec, store, ns }) {
  const leaky = kind === 'leakyBucket';
  const prefix = leaky ? 'lb' : 'tb';
  // The window is the time a drained bucket takes to refill completely.
  const quota = { limit: capacity, window: capacity / ratePerSec };
  // Keep state for at least a full refill cycle after last write so idle
  // callers don't lose their history under LRU pressure.
  const ttlMs = Math.max(60_000, Math.ceil((capacity / ratePerSec) * 1000 * 4));

  const hasTake = isFunction(store.takeToken);
  const hasCas = isFunction(store.compareAndSet);
  // Time budget of the get + compareAndSet loop, for stores without
  // `takeToken`. Every failed CAS means another check's write landed, so
  // the loop makes progress; the budget bounds a store whose CAS never
  // succeeds. When it runs out we FAIL CLOSED (deny) rather than fall back
  // to a racy `set`, which would be the double-spend the CAS prevents.
  const CAS_BUDGET_MS = 250;

  /**
   * @param {number} now
   * @param {number} tokens  Tokens left after the spend.
   * @returns {import('../index.js').LimiterResult}
   */
  const allowedResult = (now, tokens) => ({
    allowed: true,
    remaining: Math.floor(tokens),
    ...quota,
    reset: new Date(now + ((capacity - tokens) / ratePerSec) * 1000),
    retryAfter: null,
  });
  /**
   * @param {number} now
   * @param {number} tokens  Tokens available now (less than one).
   * @returns {import('../index.js').LimiterResult}
   */
  const deniedResult = (now, tokens) => {
    const retryAfter = Math.max(1, Math.ceil((1 - tokens) / ratePerSec));
    return { allowed: false, remaining: 0, ...quota, reset: new Date(now + retryAfter * 1000), retryAfter };
  };

  return {
    namespace: ns,
    // Refill the key's bucket.
    async reset(input) {
      assertKey(input, 'limiter.reset');
      await store.delete(`${prefix}:${ns}${input.key}`);
    },
    async check(input) {
      assertKey(input);
      const { key } = input;
      const storeKey = `${prefix}:${ns}${key}`;

      if (hasTake) {
        const now = Date.now();
        const taken = await /** @type {Required<import('../index.js').RateLimitStore>} */ (store).takeToken(storeKey, {
          capacity,
          ratePerSec,
          ttlMs,
          now,
          leaky,
        });
        const tokens = Number(taken.tokens);
        return taken.allowed ? allowedResult(now, tokens) : deniedResult(now, tokens);
      }

      const deadline = Date.now() + CAS_BUDGET_MS;
      for (let attempt = 0; ; attempt++) {
        const now = Date.now();
        if (attempt > 0 && now > deadline) {
          break;
        }
        const raw = await store.get(storeKey);
        const rawState = raw && raw.count !== null && raw.count !== undefined ? String(raw.count) : null;
        // A denial leaves the stored state untouched. Rewriting it would
        // re-quantize the fractional refill to milli-units and move
        // updatedAt forward on every rejected call — a client polling
        // every millisecond then gains (or loses) refill to rounding.
        const spent = spendToken(rawState, { capacity, ratePerSec, ttlMs, now, leaky });
        if (!spent.allowed) {
          return deniedResult(now, spent.tokens);
        }
        // The write that spends the last token leaves the key holding the
        // caller back, so a memory store must not evict it.
        const exhausted = spent.tokens < 1;
        if (hasCas) {
          const wrote = await /** @type {Required<import('../index.js').RateLimitStore>} */ (store).compareAndSet(
            storeKey,
            rawState,
            /** @type {string} */ (spent.state),
            ttlMs,
            { protect: exhausted },
          );
          if (!wrote) {
            // Lost the race: back off a little, with jitter so the losers
            // of one round do not collide again, then recompute.
            if (attempt >= 3) {
              await new Promise(resolve => setTimeout(resolve, Math.random() * Math.min(20, attempt * 2)));
            }
            continue;
          }
        } else {
          // The bucket state is a string; `set` is typed for the numeric counters.
          await store.set(storeKey, /** @type {any} */ (spent.state), ttlMs, { protect: exhausted });
        }
        return allowedResult(now, spent.tokens);
      }

      // CAS never succeeded within the budget — only reachable with a store
      // whose compareAndSet is broken or under extreme contention. Deny
      // without writing state.
      return { allowed: false, remaining: 0, ...quota, reset: new Date(Date.now() + 1000), retryAfter: 1 };
    },
  };
}
