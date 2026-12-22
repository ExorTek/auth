import { isFunction } from '@exortek/shared/predicates';

import { assertKey } from '../options.js';

/**
 * The one bucket implementation behind `tokenBucket` and `leakyBucket`. A fill
 * level is `capacity - tokens`, so the two admit and deny the same requests;
 * `kind` only picks how the state is stored.
 *
 * State is one compact string per key, `"<amount*1000>|<updatedAt>"`, where the
 * amount is the tokens left (`tokenBucket`) or the fill level (`leakyBucket`).
 * Tokens are recomputed on read from the elapsed time — no background timer
 * needed.
 *
 * Because token accounting is more than a simple counter, this reads the
 * state, recomputes, and writes it back. When the store exposes the
 * optional atomic `compareAndSet` (the bundled memory and Redis stores
 * both do), the write is a CAS retried on contention — concurrent
 * requests can never double-spend a token. Stores without it fall back
 * to a last-writer-wins `set`, which can race under concurrency.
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

  const hasCas = isFunction(store.compareAndSet);
  // Optimistic-concurrency bound. A failed CAS means another request's
  // write landed — so every retry round makes system-wide progress and the
  // loop terminates in at most <contenders> rounds (lock-free). The cap
  // only guards against a broken store whose CAS never succeeds; when it
  // trips, we FAIL CLOSED (deny) rather than fall back to a racy `set` —
  // an unconditional write here would be exactly the double-spend the CAS
  // exists to prevent.
  const MAX_ATTEMPTS = 32;

  return {
    namespace: ns,
    async check(input) {
      assertKey(input);
      const { key } = input;
      const storeKey = `${prefix}:${ns}${key}`;

      for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
        const now = Date.now();
        const raw = await store.get(storeKey);
        const rawState = raw && raw.count !== null && raw.count !== undefined ? String(raw.count) : null;
        let tokens = capacity;
        let updatedAt = now;
        if (rawState !== null) {
          const parsed = decodeState(rawState);
          if (parsed) {
            tokens = leaky ? capacity - parsed.amount : parsed.amount;
            updatedAt = parsed.updatedAt;
          }
        }

        const elapsedSec = Math.max(0, (now - updatedAt) / 1000);
        tokens = Math.min(capacity, tokens + elapsedSec * ratePerSec);

        let nextState;
        let result;
        // The write that spends the last token leaves the key holding the
        // caller back, so a memory store must not evict it.
        let exhausted = false;
        if (tokens < 1) {
          const deficitTokens = 1 - tokens;
          const retryAfter = Math.max(1, Math.ceil(deficitTokens / ratePerSec));
          // A denial leaves the stored state untouched. Rewriting it would
          // re-quantize the fractional refill to milli-units and move
          // updatedAt forward on every rejected call — a client polling
          // every millisecond then gains (or loses) refill to rounding.
          nextState = null;
          result = {
            allowed: false,
            remaining: 0,
            ...quota,
            reset: new Date(now + retryAfter * 1000),
            retryAfter,
          };
        } else {
          tokens -= 1;
          nextState = encodeState(leaky ? capacity - tokens : tokens, now);
          exhausted = tokens < 1;
          const secondsUntilFull = (capacity - tokens) / ratePerSec;
          result = {
            allowed: true,
            remaining: Math.floor(tokens),
            ...quota,
            reset: new Date(now + secondsUntilFull * 1000),
            retryAfter: null,
          };
        }

        if (nextState === null) {
          return result;
        }
        if (hasCas) {
          const wrote = await /** @type {Required<import('../index.js').RateLimitStore>} */ (store).compareAndSet(
            storeKey,
            rawState,
            nextState,
            ttlMs,
            { protect: exhausted },
          );
          if (!wrote) {
            continue; // lost the race — recompute on the fresh state
          }
        } else {
          // The bucket state is a string; `set` is typed for the numeric counters.
          await store.set(storeKey, /** @type {any} */ (nextState), ttlMs, { protect: exhausted });
        }
        return result;
      }

      // CAS never succeeded across every attempt — only reachable with a
      // store whose compareAndSet is broken. Deny without writing state.
      return { allowed: false, remaining: 0, ...quota, reset: new Date(Date.now() + 1000), retryAfter: 1 };
    },
  };
}

/**
 * @param {number} amount
 * @param {number} updatedAt
 * @returns {string}
 */
function encodeState(amount, updatedAt) {
  return `${Math.round(amount * 1000)}|${updatedAt}`;
}

/**
 * @param {string} raw
 * @returns {{ amount: number, updatedAt: number } | null}
 */
function decodeState(raw) {
  const s = String(raw);
  const bar = s.indexOf('|');
  if (bar <= 0) {
    return null;
  }
  const milli = Number(s.slice(0, bar));
  const updatedAt = Number(s.slice(bar + 1));
  if (!Number.isFinite(milli) || !Number.isFinite(updatedAt)) {
    return null;
  }
  return { amount: milli / 1000, updatedAt };
}
