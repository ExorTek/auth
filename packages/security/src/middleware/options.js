/**
 * Option normalisation for the framework adapters: everything that can be
 * rejected at boot is rejected here.
 */

import { isBoolean, isFunction, isInteger, isObject, isString } from '@exortek/shared/predicates';

import { cors as buildCorsCheck } from '../cors/index.js';
import { headers as buildHeaders } from '../headers/index.js';
import { assertSecret } from '../internal/csrf-secret.js';
import { invalidArgument } from '../internal/guards.js';
import { isHttpToken } from '../internal/http-token.js';
import { SAFE_METHODS } from '../internal/patterns.js';
import { assertLimiter } from '../rate-limit/options.js';
import { serializeCookie } from './cookies.js';

/**
 * @typedef {object} CsrfMiddlewareOptions
 * @property {string | Buffer} secret       Minimum 32 bytes of entropy.
 * @property {'double-submit' | 'session'} [mode='double-submit']
 *   `'session'` derives the token from the session id (`generateForSession`)
 *   instead of a cookie; `cookieName` / `cookieOptions` are then unused.
 * @property {(req: unknown) => string | undefined} [getSessionId]
 *   Required with `mode: 'session'`, rejected otherwise. Synchronous: run your
 *   session middleware first and read the id it left on the request.
 * @property {string} [cookieName='__Host-csrf']
 * @property {string} [headerName='x-csrf-token']
 * @property {string} [formField]           Form body field name. Defaults to
 *                                          `cookieName`, but overriding lets
 *                                          you decouple cookie naming from the
 *                                          `<input name="…">` your templates use.
 * @property {string[]} [ignoreMethods=['GET','HEAD','OPTIONS']]
 * @property {object} [cookieOptions]       Overrides for the Set-Cookie flags, e.g. `{ partitioned: true }` (needs secure).
 * @property {(req: unknown) => string | undefined} [tokenFromRequest]
 * @property {boolean} [eager=false]  Issue the cookie on every safe request that arrives
 *   without one. By default it is issued only when the handler calls
 *   `req.csrfToken()`, so pages that render no form set no cookie and stay cacheable.
 * @property {boolean} [fetchMetadata=false]  Decide unsafe requests by `Sec-Fetch-Site`
 *   where the browser sends it: `same-origin` / `none` pass without a token,
 *   `cross-site` is refused. `same-site`, or no header, needs the token.
 */

/**
 * @typedef {object} RateLimitMiddlewareOptions
 * @property {{ check: Function }} limiter
 * @property {(req: unknown) => string | undefined | Promise<string | undefined>} [keyGenerator]
 * @property {(req: unknown) => boolean | Promise<boolean>} [skip]
 *   Return true to let a request through without counting it (a health
 *   check, a monitor that proves who it is). Runs before the key is derived.
 * @property {(req: unknown, res: unknown, result: object) => unknown} [onDenied]
 *   Runs when a request is denied. The request ends afterwards: if the callback
 *   sent no response, the default 429 is sent. Return exactly `false` to let the
 *   request continue instead (log-only mode).
 * @property {'shared' | 'deny'} [onMissingKey='shared']
 *   What to do when no key can be derived (no client IP, or `keyGenerator`
 *   returned nothing). `'shared'` counts every such request against one
 *   common bucket; `'deny'` answers 429. Never unlimited.
 * @property {false | 'legacy' | 'draft' | 'draft-8' | RateLimitHeaderNames} [headers='legacy']
 *   Which rate-limit response headers to send.
 * @property {'deny' | 'allow' | ((err: unknown, req: unknown) => 'deny' | 'allow' | Promise<'deny' | 'allow'>)} [onStoreError='deny']
 *   What to do when the limiter cannot answer (its store is down). `'deny'`
 *   answers 503 `{ error: 'RateLimitUnavailable' }` with `Retry-After: 5` on
 *   every framework, never the error's message; `'allow'` lets the request
 *   through unlimited. A function decides per request; a throw means `'deny'`.
 * @property {(err: unknown, req: unknown) => unknown} [onError]
 *   Called with the limiter's error before `onStoreError` decides, for
 *   logging. Its own errors are ignored.
 * @property {'onRequest' | 'preHandler'} [hook]
 *   Fastify only: the hook the limiter runs in. `onRequest` (the default
 *   without a `keyGenerator`) refuses a client before its body is read;
 *   `preHandler` (the default with one) runs after the body is parsed and
 *   after earlier `preHandler` hooks, such as the session plugin's, so a
 *   `keyGenerator` can read `request.body` or `request.session`.
 * @property {number} [ipv6Subnet=64]
 *   The default key groups IPv6 clients by this prefix length — one host
 *   usually owns a whole /64, so a per-address key lets it rotate through
 *   2^64 buckets.
 *
 * The default key is the framework's client IP (`req.ip` / `request.ip`),
 * which honours the framework's own trust-proxy setting — configure proxy
 * trust there (Express `app.set('trust proxy', …)`, Fastify `trustProxy`).
 * A `trustProxy` option here is rejected for that reason.
 */

/**
 * @typedef {object} SecurityMiddlewareOptions
 * @property {import('../headers/index.js').HeadersOptions | boolean} [headers]
 * @property {import('../cors/index.js').CorsOptions | false} [cors]
 * @property {CsrfMiddlewareOptions | false} [csrf]
 * @property {RateLimitMiddlewareOptions | false} [rateLimit]
 */

const CSRF_DEFAULT_COOKIE_FLAGS = Object.freeze({
  httpOnly: true,
  secure: true,
  // Lax: the signed token is the defence. Strict drops the cookie on a
  // link from another site, and the token minted then breaks forms open in
  // other tabs.
  sameSite: 'lax',
  path: '/',
});

/**
 * Normalize the CSRF options into a fully-populated config with defaults.
 *
 * @param {CsrfMiddlewareOptions} options
 */
export function normalizeCsrf(options) {
  assertSecret(options.secret, 'csrf.secret');
  const mode = options.mode ?? 'double-submit';
  if (mode !== 'double-submit' && mode !== 'session') {
    throw invalidArgument("csrf.mode must be 'double-submit' or 'session'");
  }
  const session = mode === 'session';
  if (session && !isFunction(options.getSessionId)) {
    throw invalidArgument("csrf.getSessionId must be a function with mode: 'session'");
  }
  if (!session && options.getSessionId !== undefined) {
    throw invalidArgument("csrf.getSessionId needs mode: 'session'");
  }
  const cookieName = options.cookieName ?? '__Host-csrf';
  // Browsers match the prefix case-insensitively (RFC 6265bis).
  if (!session && !cookieName.toLowerCase().startsWith('__host-')) {
    // The signed double-submit token is not bound to a session; what stops
    // an attacker planting their own valid cookie+token pair is the
    // __Host- prefix (no Domain, Secure, Path=/ — unwritable from a
    // sibling subdomain or over plain http).
    process.emitWarning(
      `csrf.cookieName ${JSON.stringify(cookieName)} lacks the __Host- prefix; a sibling subdomain can then plant a valid token. Keep __Host- or bind tokens to the session with csrf.generateForSession().`,
      { code: 'EXORTEK_SECURITY_CSRF_COOKIE_PREFIX' },
    );
  }
  const fetchMetadata = options.fetchMetadata ?? false;
  if (!isBoolean(fetchMetadata)) {
    throw invalidArgument('csrf.fetchMetadata must be a boolean');
  }
  const eager = options.eager ?? false;
  if (!isBoolean(eager)) {
    throw invalidArgument('csrf.eager must be a boolean');
  }
  const cookieOptions = { ...CSRF_DEFAULT_COOKIE_FLAGS, ...(options.cookieOptions ?? {}) };
  // Serialise once and discard: a bad name or attribute throws at boot, not on the first request.
  if (!session) {
    serializeCookie(cookieName, '', cookieOptions);
  }
  return {
    getSessionId: session ? options.getSessionId : null,
    secret: options.secret,
    cookieName,
    headerName: (options.headerName ?? 'x-csrf-token').toLowerCase(),
    formField: options.formField ?? options.cookieName ?? '__Host-csrf',
    ignoreMethods: new Set(
      (options.ignoreMethods ?? [...SAFE_METHODS]).map((/** @type {string} */ m) => m.toUpperCase()),
    ),
    cookieOptions,
    tokenFromRequest: options.tokenFromRequest,
    fetchMetadata,
    eager,
  };
}

/**
 * Normalize the rate-limit options. `limiter` is required.
 *
 * @param {RateLimitMiddlewareOptions} options
 */
export function normalizeRateLimit(options) {
  assertLimiter(options.limiter, 'rateLimit.limiter');
  if (/** @type {{ trustProxy?: unknown }} */ (options).trustProxy !== undefined) {
    // Never read: the client IP comes from the framework, which owns proxy
    // trust. Failing loudly beats letting callers believe it does something.
    throw invalidArgument(
      "rateLimit.trustProxy is not supported — configure your framework's trust-proxy setting instead",
    );
  }
  for (const name of /** @type {const} */ (['keyGenerator', 'onDenied', 'skip'])) {
    if (options[name] !== undefined && !isFunction(options[name])) {
      throw invalidArgument(`rateLimit.${name} must be a function`);
    }
  }
  const onMissingKey = options.onMissingKey ?? 'shared';
  if (onMissingKey !== 'shared' && onMissingKey !== 'deny') {
    throw invalidArgument("rateLimit.onMissingKey must be 'shared' or 'deny'");
  }
  const ipv6Subnet = options.ipv6Subnet ?? 64;
  if (!isInteger(ipv6Subnet) || ipv6Subnet < 1 || ipv6Subnet > 128) {
    throw invalidArgument('rateLimit.ipv6Subnet must be an integer between 1 and 128');
  }
  const onStoreError = options.onStoreError ?? 'deny';
  if (onStoreError !== 'deny' && onStoreError !== 'allow' && !isFunction(onStoreError)) {
    throw invalidArgument("rateLimit.onStoreError must be 'deny', 'allow' or a function");
  }
  if (options.onError !== undefined && !isFunction(options.onError)) {
    throw invalidArgument('rateLimit.onError must be a function');
  }
  const hook = options.hook ?? (options.keyGenerator === undefined ? 'onRequest' : 'preHandler');
  if (hook !== 'onRequest' && hook !== 'preHandler') {
    throw invalidArgument("rateLimit.hook must be 'onRequest' or 'preHandler'");
  }
  return {
    limiter: options.limiter,
    keyGenerator: options.keyGenerator,
    skip: options.skip,
    onDenied: options.onDenied,
    onMissingKey,
    onStoreError,
    onError: options.onError,
    hook: /** @type {'onRequest' | 'preHandler'} */ (hook),
    ipv6Subnet,
    headers: normalizeRateLimitHeaders(options.headers ?? 'legacy'),
  };
}

/**
 * @typedef {object} RateLimitHeaderNames
 * @property {string | false} [limit]      Header name for the quota. Off unless set.
 * @property {string | false} [remaining]  Header name for remaining budget.
 * @property {string | false} [reset]      Header name for the reset time (epoch seconds).
 * @property {string | false} [retryAfter] Header name for the deny hint.
 */

/**
 * @typedef {object} NormalizedRateLimitHeaders
 * @property {string | false} limit
 * @property {string | false} remaining
 * @property {string | false} reset
 * @property {boolean} resetDelta  Send `reset` as seconds from now, not epoch seconds.
 * @property {string | false} retryAfter
 * @property {boolean} [structured]  Send the draft-08 structured fields.
 */

/** @type {Readonly<Record<'legacy' | 'draft' | 'draft-8', NormalizedRateLimitHeaders>>} */
const HEADER_PRESETS = Object.freeze({
  // Historical widely-deployed names — matches express-rate-limit / helmet
  // demos. Default for backward compatibility.
  legacy: {
    limit: false,
    remaining: 'X-RateLimit-Remaining',
    reset: 'X-RateLimit-Reset',
    resetDelta: false,
    retryAfter: 'Retry-After',
  },
  // draft-ietf-httpapi-ratelimit-headers-06: RateLimit-Reset is the number
  // of seconds until the window resets, not a timestamp.
  draft: {
    limit: 'RateLimit-Limit',
    remaining: 'RateLimit-Remaining',
    reset: 'RateLimit-Reset',
    resetDelta: true,
    retryAfter: 'Retry-After',
  },
  // draft-ietf-httpapi-ratelimit-headers-08: two structured fields, `RateLimit`
  // and `RateLimit-Policy`. Later drafts rename `r`/`t`, so the preset is
  // pinned to the draft number.
  'draft-8': {
    limit: false,
    remaining: false,
    reset: false,
    resetDelta: false,
    retryAfter: 'Retry-After',
    structured: true,
  },
});

/**
 * Normalize the `headers` option on rate-limit middleware into a
 * `{ remaining, reset, retryAfter }` object with either string names or
 * `false` for "skip this one". Accepts:
 *   - `false`                 — emit nothing (privacy / info-leak posture)
 *   - `'legacy'` (default)    — `X-RateLimit-*` + `Retry-After`
 *   - `'draft'`               — `RateLimit-*` per draft-ietf-httpapi-ratelimit-headers-06
 *   - `'draft-8'`             — `RateLimit` + `RateLimit-Policy` per draft-08
 *   - object                  — override individual names / disable individually
 *
 * @param {RateLimitMiddlewareOptions['headers']} input
 * @returns {NormalizedRateLimitHeaders}
 */
function normalizeRateLimitHeaders(input) {
  if (input === false) {
    return { limit: false, remaining: false, reset: false, resetDelta: false, retryAfter: false };
  }
  if (isString(input)) {
    const preset = HEADER_PRESETS[/** @type {keyof typeof HEADER_PRESETS} */ (input)];
    if (!preset) {
      throw invalidArgument(`rateLimit.headers preset must be 'legacy', 'draft' or 'draft-8'; got '${input}'`);
    }
    return { ...preset };
  }
  if (isObject(input)) {
    for (const field of /** @type {const} */ (['limit', 'remaining', 'reset', 'retryAfter'])) {
      const name = input[field];
      if (name !== undefined && name !== false && !isHttpToken(name)) {
        throw invalidArgument(
          `rateLimit.headers.${field} must be a header name or false; got ${JSON.stringify(name) ?? String(name)}`,
        );
      }
    }
    // Start from the legacy preset and let user-supplied fields override.
    // `false` on any field disables just that header.
    return {
      limit: input.limit ?? false,
      remaining: input.remaining ?? HEADER_PRESETS.legacy.remaining,
      reset: input.reset ?? HEADER_PRESETS.legacy.reset,
      resetDelta: false,
      retryAfter: input.retryAfter ?? HEADER_PRESETS.legacy.retryAfter,
    };
  }
  throw invalidArgument("rateLimit.headers must be false, 'legacy', 'draft', 'draft-8', or an object mapping");
}

/**
 * Normalize the umbrella `securityMiddleware()` options. Returns per-concern
 * configs (or `null` when disabled) that adapters compose.
 *
 * @param {SecurityMiddlewareOptions} options
 */
export function normalizeUmbrella(options = {}) {
  const responseHeaders =
    options.headers === false
      ? null
      : buildHeaders(options.headers === true || options.headers === undefined ? {} : options.headers);

  const corsCheck = options.cors === undefined || options.cors === false ? null : buildCorsCheck(options.cors);

  const csrf = options.csrf === undefined || options.csrf === false ? null : normalizeCsrf(options.csrf);

  const rateLimit =
    options.rateLimit === undefined || options.rateLimit === false ? null : normalizeRateLimit(options.rateLimit);

  return { responseHeaders, corsCheck, csrf, rateLimit };
}
