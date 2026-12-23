import { isFunction } from '@exortek/shared/predicates';

import { assertObject, invalidArgument } from '../internal/guards.js';
import { parseDuration } from './duration.js';
import { assertKey, assertStore, namespacePrefix } from './options.js';

/**
 * @typedef {object} SlowDownConfig
 * @property {import('./index.js').RateLimitStore} store
 * @property {string | number} window   Duration string ('1m', '30s') or ms.
 * @property {number} delayAfter        First `delayAfter` requests are free;
 *                                     subsequent ones get progressively delayed.
 * @property {number} delayMs           Base per-request delay after the free window.
 * @property {number} [maxDelayMs=20000]  Cap the per-request delay.
 * @property {'linear' | 'exponential'} [growth='linear']
 *   `linear`: delay = delayMs * excess.
 *   `exponential`: delay = delayMs * 2^(excess - 1) (capped by maxDelayMs).
 * @property {string | false} [name]  Key namespace. Default: derived from the config, so throttles with
 *   different settings on one store never share counters. Set it to keep two identical throttles apart;
 *   `false` keeps the unprefixed `sd:<key>:<bucket>` keys.
 */

/**
 * Progressive-delay throttle — a "soft" rate limiter that never rejects but
 * slows abusers down. Sits nicely IN FRONT of a hard limiter: `slowDown`
 * catches naive scrapers cheaply, the limiter catches the persistent ones.
 *
 * The returned object exposes `.check({ key })` matching the rate-limit
 * contract, so `multi({ limiters: [slowDown(...), rateLimit.fixed(...)] })`
 * composes them.
 *
 * **DoS caveat.** The delay is implemented by holding the request open on
 * `setTimeout` — each slowed request continues to occupy a socket + an
 * event-loop slot for the duration of its delay. An attacker who does not
 * care about latency can trivially exhaust concurrent connections. Always
 * pair with (a) a hard `maxConnections` on `http.Server` or a `limit_conn`
 * at your reverse proxy, and (b) a real rejecting limiter downstream (fed
 * by `multi({ limiters: [slowDown(...), rateLimit.sliding(...)] })`) so the
 * abuser eventually gets a `429` and the socket is released.
 *
 * @param {SlowDownConfig} config
 * @returns {{ namespace: string, check: (input: { key: string }) => Promise<{
 *   allowed: boolean, remaining: number, reset: Date | null,
 *   retryAfter: number | null, delayMs: number,
 * }> }}
 */
export function slowDown(config) {
  assertObject(config, 'slowDown.config');
  assertStore(config.store, 'slowDown.config', ['incr']);
  if (!Number.isInteger(config.delayAfter) || config.delayAfter < 0) {
    throw invalidArgument(`slowDown.config.delayAfter must be a non-negative integer; got ${config.delayAfter}`);
  }
  if (!Number.isFinite(config.delayMs) || config.delayMs < 0) {
    throw invalidArgument(`slowDown.config.delayMs must be a non-negative number; got ${config.delayMs}`);
  }

  const windowMs = parseDuration(config.window, 'slowDown.window');
  const maxDelayMs = config.maxDelayMs ?? 20_000;
  // A string such as '5s' made every delay NaN, which sleeps for no time.
  if (!Number.isFinite(maxDelayMs) || maxDelayMs < 0) {
    throw invalidArgument(`slowDown.config.maxDelayMs must be a non-negative number; got ${config.maxDelayMs}`);
  }
  const growth = config.growth ?? 'linear';
  if (growth !== 'linear' && growth !== 'exponential') {
    throw invalidArgument(`slowDown.config.growth must be 'linear' or 'exponential'; got ${config.growth}`);
  }
  const derived = `${config.delayAfter}-${windowMs}-${config.delayMs}-${maxDelayMs}-${growth}`;
  const ns = namespacePrefix(config, 'slowDown', derived, 'slowDown');

  return {
    namespace: ns,
    async check(input) {
      assertKey(input, 'slowDown.check');
      const bucketId = Math.floor(Date.now() / windowMs);
      const storeKey = `sd:${ns}${input.key}:${bucketId}`;
      // A counter past `delayAfter` is what slows the client; a bounded
      // store keeps it rather than let junk keys reset the delay.
      const { count } = await config.store.incr(storeKey, windowMs, { limit: config.delayAfter });
      // The delay resets when the bucket id changes, not when the store
      // entry (first hit + windowMs) expires.
      const endsAt = (bucketId + 1) * windowMs;

      const excess = Math.max(0, count - config.delayAfter);
      let delayMs = 0;
      if (excess > 0) {
        delayMs =
          growth === 'exponential'
            ? Math.min(maxDelayMs, config.delayMs * 2 ** (excess - 1))
            : Math.min(maxDelayMs, config.delayMs * excess);
      }
      if (delayMs > 0) {
        await sleep(delayMs);
      }
      return {
        allowed: true,
        remaining: Math.max(0, config.delayAfter - count),
        reset: new Date(endsAt),
        retryAfter: null,
        delayMs,
      };
    },
  };
}

/**
 * @param {number} ms
 * @returns {Promise<void>}
 */
function sleep(ms) {
  return new Promise(r => {
    const t = setTimeout(r, ms);
    if (isFunction(t.unref)) {
      t.unref();
    }
  });
}
