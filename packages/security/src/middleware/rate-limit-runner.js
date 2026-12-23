import { isStoreFull } from '@exortek/shared/bounded-map';
import { isString } from '@exortek/shared/predicates';

import { ipKey } from './ip-key.js';

const MISSING_KEY = '__unattributed__';

/**
 * @param {import('../rate-limit/index.js').LimiterResult} result
 */
function rateLimitDenialBody(result) {
  return {
    error: 'RateLimited',
    message: `Rate limit exceeded. Retry in ${result.retryAfter ?? 1}s.`,
    retryAfter: result.retryAfter ?? 1,
  };
}

const secondsUntil = (/** @type {Date} */ date) => Math.max(0, Math.ceil((date.getTime() - Date.now()) / 1000));

/**
 * @param {import('./runners.js').AdapterContext} ctx
 * @param {import('../rate-limit/index.js').LimiterResult} result
 */
function setStructuredRateLimit(ctx, result) {
  // A limiter that does not report its quota (an active ban, a custom limiter)
  // has no policy to state. Structured-field integers: no fractions.
  if (result.limit !== undefined) {
    const window = result.window === undefined ? '' : `;w=${Math.max(1, Math.ceil(result.window))}`;
    ctx.setHeader('RateLimit-Policy', `"default";q=${result.limit}${window}`);
  }
  const reset = result.reset instanceof Date ? `;t=${secondsUntil(result.reset)}` : '';
  ctx.setHeader('RateLimit', `"default";r=${Math.max(0, Math.floor(result.remaining))}${reset}`);
}

/** @type {WeakSet<object>} */
const warnedUnattributed = new WeakSet();

/**
 * Say once per limiter that requests are sharing one bucket. On Fastify a
 * `keyGenerator` that reads the body or the session in `onRequest` sees
 * neither, and every client then counts against everyone else's budget.
 *
 * @param {object} rateLimit
 */
function warnUnattributed(rateLimit) {
  if (warnedUnattributed.has(rateLimit)) {
    return;
  }
  warnedUnattributed.add(rateLimit);
  process.emitWarning(
    `rate limit: a request had no key, so it counts against the shared "${MISSING_KEY}" bucket. If your keyGenerator reads the body or the session on Fastify, run the limiter in preHandler (rateLimit.hook).`,
    { code: 'EXORTEK_SECURITY_UNATTRIBUTED_RATE_LIMIT' },
  );
}

// How long a client is asked to wait while the limiter's store is down.
const UNAVAILABLE_RETRY_AFTER_SECONDS = 5;

/**
 * The limiter could not answer (its store is down). Every framework gets the
 * same response, which never carries the error's message: a driver's text
 * can name the store's host and port.
 *
 * @param {ReturnType<typeof import('./options.js').normalizeRateLimit>} rateLimit
 * @param {import('./runners.js').AdapterContext} ctx
 * @param {unknown} err
 * @returns {Promise<unknown>}
 */
async function limiterUnavailable(rateLimit, ctx, err) {
  const req = ctx.rawReq();
  if (rateLimit.onError) {
    try {
      await rateLimit.onError(err, req);
    } catch {
      // A failing logger must not change the answer.
    }
  }
  let decision = rateLimit.onStoreError;
  if (typeof decision === 'function') {
    try {
      decision = await decision(err, req);
    } catch {
      decision = 'deny';
    }
  }
  if (decision === 'allow') {
    return null;
  }
  ctx.setHeader('Retry-After', String(UNAVAILABLE_RETRY_AFTER_SECONDS));
  return ctx.json(503, { error: 'RateLimitUnavailable' });
}

/**
 * @param {ReturnType<typeof import('./options.js').normalizeRateLimit>} rateLimit
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
export async function runRateLimit(rateLimit, ctx) {
  if (rateLimit.skip && (await rateLimit.skip(ctx.rawReq())) === true) {
    return null;
  }
  // A keyGenerator that looks the client up (API key, session) is async;
  // awaiting it keeps a Promise from being read as a missing key.
  let key = rateLimit.keyGenerator ? await rateLimit.keyGenerator(ctx.rawReq()) : ipKey(ctx.ip(), rateLimit.ipv6Subnet);
  if (!isString(key) || key.length === 0) {
    // Fail closed: a request we cannot attribute is still limited.
    if (rateLimit.onMissingKey === 'deny') {
      return ctx.json(429, { error: 'RateLimited', message: 'Request could not be attributed to a client' });
    }
    key = MISSING_KEY;
    warnUnattributed(rateLimit);
  }
  let result;
  try {
    result = await rateLimit.limiter.check({ key });
  } catch (err) {
    // A memory store full of live throttles refuses a key it has never
    // seen. Deny that client instead of failing the request with a 500.
    if (isStoreFull(err)) {
      return ctx.json(429, { error: 'RateLimited', message: 'Too many clients are being tracked; try again later' });
    }
    return limiterUnavailable(rateLimit, ctx, err);
  }
  const hn = rateLimit.headers;
  if (hn.retryAfter && result.retryAfter != null) {
    ctx.setHeader(hn.retryAfter, String(result.retryAfter));
  }
  if (hn.remaining) {
    ctx.setHeader(hn.remaining, String(result.remaining));
  }
  if (hn.limit && result.limit !== undefined) {
    ctx.setHeader(hn.limit, String(result.limit));
  }
  if (hn.reset && result.reset instanceof Date) {
    const resetMs = result.reset.getTime();
    ctx.setHeader(hn.reset, String(hn.resetDelta ? secondsUntil(result.reset) : Math.floor(resetMs / 1000)));
  }
  if (hn.structured) {
    setStructuredRateLimit(ctx, result);
  }
  if (result.allowed) {
    return null;
  }
  if (rateLimit.onDenied) {
    const handled = await rateLimit.onDenied(ctx.rawReq(), ctx.rawRes(), result);
    if (handled === false) {
      // Explicit opt-out (log-only / shadow mode): let the request continue.
      return null;
    }
    // A denial ends the request whatever onDenied returned: a callback that
    // only wrote the response returns undefined, and continuing would run
    // the rate-limited handler anyway. If it sent nothing, send the default.
    return ctx.responded() ? true : ctx.json(429, rateLimitDenialBody(result));
  }
  return ctx.json(429, rateLimitDenialBody(result));
}
