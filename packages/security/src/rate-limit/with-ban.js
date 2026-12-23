import { isFunction } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';
import { parseDuration } from './duration.js';
import { assertKey, assertLimiter, assertStore, namespacePrefix } from './options.js';

/**
 * Wrap any limiter with a violation-count ban policy. When a caller
 * triggers `threshold` denials within `trackingWindow`, we bump them to
 * a hard ban for `banDuration` — subsequent `.check()` calls short-circuit
 * to denied without touching the base limiter.
 *
 * Sits nicely on top of a stricter-than-you-need limiter: the base
 * limiter catches ordinary abuse, `withBan` catches persistent abuse
 * cheaply (a single `store.get` per request while in the ban window,
 * no HMAC / no algorithm work).
 *
 *   const limiter = rateLimit.withBan(
 *     rateLimit.sliding({ requests: 20, window: '1m', store }),
 *     { store, threshold: 5, banDuration: '1h' },
 *   )
 *
 * State is written with the prefixes `bs:<ns>v:<key>` (violation counter,
 * TTL = trackingWindow) and `bs:<ns>b:<key>` (ban marker, TTL = banDuration),
 * where `<ns>` is `<name>:` — `options.name`, else the wrapped limiter's own
 * namespace, so bans never leak between limiters that share a store.
 * `name: false` keeps the legacy `bs:v:<key>` / `bs:b:<key>` keys.
 * You can share the base limiter's store or provide a dedicated one.
 *
 * @param {import('./index.js').Limiter} limiter
 * @param {{
 *   store: import('./index.js').RateLimitStore,
 *   threshold: number,
 *   banDuration: string | number,
 *   trackingWindow?: string | number,
 *   name?: string | false,
 * }} options
 * @returns {import('./index.js').Limiter}
 */
export function withBan(limiter, options) {
  assertLimiter(limiter, 'rateLimit.withBan.limiter');
  assertStore(options?.store, 'rateLimit.withBan.options', ['get', 'incr', 'set']);
  if (!Number.isInteger(options.threshold) || options.threshold < 1) {
    throw invalidArgument(`rateLimit.withBan.options.threshold must be a positive integer; got ${options.threshold}`);
  }
  const banMs = parseDuration(options.banDuration, 'banDuration');
  const trackingMs = parseDuration(options.trackingWindow ?? options.banDuration, 'trackingWindow');
  const store = options.store;
  // Ban keys live under the wrapped limiter's namespace, so a ban earned on
  // one route never bans the client on another limiter of the same store.
  // Without one to inherit, the caller must name it (or opt out with false).
  const inherited = limiter.namespace ? limiter.namespace.slice(0, -1) : undefined;
  if (options.name === undefined && inherited === undefined) {
    throw invalidArgument(
      'rateLimit.withBan.options.name is required: the wrapped limiter has no namespace, and without one every withBan on this store would share its bans',
    );
  }
  const ns = namespacePrefix({ name: options.name ?? inherited }, 'withBan', '');

  return {
    // Reset the wrapped limiter and forget the key's violations and ban.
    async reset(input) {
      assertKey(input, 'rateLimit.withBan.reset');
      await Promise.all([
        isFunction(limiter.reset) ? limiter.reset(input) : undefined,
        store.delete?.(`bs:${ns}v:${input.key}`),
        store.delete?.(`bs:${ns}b:${input.key}`),
      ]);
    },
    async refund(input) {
      if (isFunction(limiter.refund)) {
        await limiter.refund(input);
      }
    },
    async check(input) {
      assertKey(input, 'rateLimit.withBan.check');
      const banKey = `bs:${ns}b:${input.key}`;
      const banned = await store.get(banKey);
      if (banned && banned.expiresAt > Date.now()) {
        const retryAfter = Math.max(1, Math.ceil((banned.expiresAt - Date.now()) / 1000));
        return {
          allowed: false,
          remaining: 0,
          reset: new Date(banned.expiresAt),
          retryAfter,
        };
      }

      const result = await limiter.check(input);
      if (!result.allowed) {
        // Kept by a bounded store: evicting it would wipe the progress
        // toward a ban of a client that stays just under the threshold.
        const { count } = await store.incr(`bs:${ns}v:${input.key}`, trackingMs, { limit: 0 });
        if (count >= options.threshold) {
          await store.set(banKey, 1, banMs, { protect: true });
        }
      }
      return result;
    },
  };
}
