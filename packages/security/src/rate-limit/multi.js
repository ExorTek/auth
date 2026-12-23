import { isArray, isFunction, isString } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';
import { assertLimiter, namespacePrefix } from './options.js';

/**
 * Combine multiple limiters into one. A request is allowed only if **every**
 * inner limiter allows it; when any denies, the request is rejected with
 * the strictest `retryAfter` (max over deniers).
 *
 * Use for API-key style layered quotas — e.g. 100/min AND 1k/hour AND 10k/day.
 * Each inner limiter is a fully-formed limiter object; they can differ in
 * algorithm, window, or even backing store.
 *
 * By default every layer is checked at once and counts the request. With
 * `sequential: true` the layers are checked in order and the first denial
 * stops the rest: put the per-IP layer first, and a client the IP layer
 * refuses no longer spends the per-account budget of the accounts it tries.
 *
 * `name` sets the namespace `withBan()` keeps its bans under; by default it
 * is the layers' namespaces joined with `+`.
 *
 * @param {{ limiters: Array<import('./index.js').Limiter>, sequential?: boolean, name?: string | false }} config
 * @returns {import('./index.js').Limiter}
 */
export function multi(config) {
  if (!config || !isArray(config.limiters) || config.limiters.length === 0) {
    throw invalidArgument('rateLimit.multi: config.limiters must be a non-empty array of limiter objects');
  }
  for (const [i, limiter] of config.limiters.entries()) {
    assertLimiter(limiter, `rateLimit.multi: limiters[${i}]`);
  }
  const limiters = config.limiters;
  if (config.sequential !== undefined && typeof config.sequential !== 'boolean') {
    throw invalidArgument('rateLimit.multi: config.sequential must be a boolean');
  }
  const sequential = config.sequential === true;
  // The namespace withBan() scopes its bans to: the name given, else the
  // layers' namespaces together. None when a layer has no namespace.
  const inner = limiters.map(l => l.namespace);
  const namespace =
    config.name !== undefined
      ? namespacePrefix({ name: config.name }, 'multi', '')
      : inner.every(ns => isString(ns) && ns.length > 0)
        ? `${inner.map(ns => /** @type {string} */ (ns).slice(0, -1)).join('+')}:`
        : undefined;

  return {
    namespace,
    // Reset or refund every layer that supports it.
    async reset(input) {
      await Promise.all(limiters.map(l => (isFunction(l.reset) ? l.reset(input) : undefined)));
    },
    async refund(input) {
      await Promise.all(limiters.map(l => (isFunction(l.refund) ? l.refund(input) : undefined)));
    },
    async check(input) {
      // The checks run concurrently and each records the hit in its own store,
      // so a request that one limiter denies (or a check that throws) still
      // counts against the others. If atomicity across layers matters to you,
      // use a single limiter with a longer window.
      const results = sequential
        ? await checkInOrder(limiters, input)
        : await Promise.all(limiters.map(l => l.check(input)));

      let strictestRetryAfter = 0;
      let earliestReset = null;
      let minRemaining = Infinity;
      let tightest = null;
      let anyDenied = false;

      for (const r of results) {
        if (!r.allowed) {
          anyDenied = true;
          if ((r.retryAfter ?? 0) > strictestRetryAfter) {
            strictestRetryAfter = r.retryAfter ?? 0;
          }
        }
        if (r.remaining < minRemaining) {
          minRemaining = r.remaining;
          tightest = r;
        }
        if (r.reset && (!earliestReset || r.reset < earliestReset)) {
          earliestReset = r.reset;
        }
      }

      if (anyDenied) {
        return {
          allowed: false,
          remaining: 0,
          ...quotaOf(tightest),
          reset: earliestReset,
          retryAfter: strictestRetryAfter || 1,
        };
      }
      return {
        allowed: true,
        remaining: minRemaining === Infinity ? 0 : minRemaining,
        ...quotaOf(tightest),
        reset: earliestReset,
        retryAfter: null,
      };
    },
  };
}

/**
 * Check the layers one after another and stop at the first denial, so a
 * request an earlier layer refuses (the per-IP limit) is not counted by the
 * later ones (the per-account limit).
 *
 * @param {import('./index.js').Limiter[]} limiters
 * @param {import('./index.js').CheckInput} input
 */
async function checkInOrder(limiters, input) {
  const results = [];
  for (const limiter of limiters) {
    const result = await limiter.check(input);
    results.push(result);
    if (!result.allowed) {
      break;
    }
  }
  return results;
}

/**
 * @param {import('./index.js').LimiterResult | null} result
 */
function quotaOf(result) {
  return result && result.limit !== undefined ? { limit: result.limit, window: result.window } : {};
}
