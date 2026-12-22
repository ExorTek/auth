import { parseCookies as sharedParseCookies, serialiseCookie as sharedSerialiseCookie } from '@exortek/shared/cookie';
import { isIP } from 'node:net';

import { isBoolean, isFunction, isInteger, isObject, isString } from '@exortek/shared/predicates';

import { isStoreFull } from '@exortek/shared/bounded-map';
import { cors as buildCorsCheck } from '../cors/index.js';
import { headers as buildHeaders } from '../headers/index.js';
import { isSameOrigin } from '../redirect/index.js';
import {
  generate as csrfGenerate,
  generateForSession as csrfGenerateForSession,
  verify as csrfVerify,
  verifyForSession as csrfVerifyForSession,
} from '../csrf/index.js';
import { assertSecret } from '../internal/csrf-secret.js';
import { invalidArgument } from '../internal/guards.js';
import { SAFE_METHODS } from '../internal/patterns.js';
import { assertLimiter } from '../rate-limit/options.js';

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
 * @property {boolean} [fetchMetadata=false]  Decide unsafe requests by `Sec-Fetch-Site`
 *   where the browser sends it: `same-origin` / `none` pass without a token,
 *   `cross-site` is refused. `same-site`, or no header, needs the token.
 */

/**
 * @typedef {object} RateLimitMiddlewareOptions
 * @property {{ check: Function }} limiter
 * @property {(req: unknown) => string | undefined | Promise<string | undefined>} [keyGenerator]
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
  sameSite: 'strict',
  path: '/',
});

/**
 * Normalize the CSRF options into a fully-populated config with defaults.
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
    ignoreMethods: new Set((options.ignoreMethods ?? [...SAFE_METHODS]).map(m => m.toUpperCase())),
    cookieOptions,
    tokenFromRequest: options.tokenFromRequest,
    fetchMetadata,
  };
}

/**
 * Normalize the rate-limit options. `limiter` is required.
 */
export function normalizeRateLimit(options) {
  assertLimiter(options.limiter, 'rateLimit.limiter');
  if (options.trustProxy !== undefined) {
    // Never read: the client IP comes from the framework, which owns proxy
    // trust. Failing loudly beats letting callers believe it does something.
    throw invalidArgument(
      "rateLimit.trustProxy is not supported — configure your framework's trust-proxy setting instead",
    );
  }
  const onMissingKey = options.onMissingKey ?? 'shared';
  if (onMissingKey !== 'shared' && onMissingKey !== 'deny') {
    throw invalidArgument("rateLimit.onMissingKey must be 'shared' or 'deny'");
  }
  const ipv6Subnet = options.ipv6Subnet ?? 64;
  if (!isInteger(ipv6Subnet) || ipv6Subnet < 1 || ipv6Subnet > 128) {
    throw invalidArgument('rateLimit.ipv6Subnet must be an integer between 1 and 128');
  }
  return {
    limiter: options.limiter,
    keyGenerator: options.keyGenerator,
    onDenied: options.onDenied,
    onMissingKey,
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
 */
function normalizeRateLimitHeaders(input) {
  if (input === false) {
    return { limit: false, remaining: false, reset: false, resetDelta: false, retryAfter: false };
  }
  if (isString(input)) {
    const preset = HEADER_PRESETS[input];
    if (!preset) {
      throw invalidArgument(`rateLimit.headers preset must be 'legacy', 'draft' or 'draft-8'; got '${input}'`);
    }
    return { ...preset };
  }
  if (isObject(input)) {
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

// Small helpers used by adapters below.

function issueCsrfToken(csrfConfig) {
  return csrfGenerate(csrfConfig.secret);
}

function verifyCsrfPair(csrfConfig, cookie, headerValue) {
  return csrfVerify(cookie, headerValue, csrfConfig.secret);
}

export function serializeCookie(name, value, opts) {
  try {
    return sharedSerialiseCookie(name, value, opts);
  } catch (err) {
    throw invalidArgument(err instanceof Error ? err.message : String(err), { cause: err });
  }
}

export const parseCookies = sharedParseCookies;

function rateLimitDenialBody(result) {
  return {
    error: 'RateLimited',
    message: `Rate limit exceeded. Retry in ${result.retryAfter ?? 1}s.`,
    retryAfter: result.retryAfter ?? 1,
  };
}

// Also re-export the raw builders so adapters don't reach around us.
export { buildCorsCheck, buildHeaders };

// -------------------------------------------------------------------
// Framework-neutral runners.
//
// Each adapter (`express.js`, `fastify.js`)
// builds a small `AdapterContext` from its native request/response and
// hands it to these runners. Runners read the request via `ctx.method`
// / `ctx.getHeader` / `ctx.cookies` and write via `ctx.setHeader` /
// `ctx.setCookie` / `ctx.json` / `ctx.noContent`. Return values:
//
//   - `null | undefined` — the concern did not terminate the response;
//     the caller should continue the middleware chain.
//   - anything truthy — the concern terminated (deny / preflight); the
//     caller should stop the chain (Express: skip `next()`; Fastify:
//     the reply is already sent).
// -------------------------------------------------------------------

/**
 * @typedef {object} AdapterContext
 * @property {() => string} method  Uppercased HTTP method.
 * @property {(name: string) => string | undefined} getHeader
 *   Case-insensitive header lookup on the request.
 * @property {() => Record<string, string>} cookies
 *   Parsed request cookies.
 * @property {() => string | undefined} ownOrigin
 *   The origin this request was addressed to (`scheme://host[:port]`), built
 *   by {@link requestOrigin} from the framework's view of scheme and host, so
 *   `X-Forwarded-*` counts only when the framework's trust-proxy setting says so.
 * @property {() => unknown} body
 *   Parsed request body (or undefined) — used by the CSRF form-field
 *   fallback when a token isn't in the header.
 * @property {(name: string, value: string) => void} setHeader
 *   Overwrite (or first-write) a response header.
 * @property {(name: string, value: string) => void} setHeaderIfAbsent
 *   Set a response header only if it isn't already present.
 * @property {(cookieName: string, cookieValue: string, cookieOptions: object) => void} setCookie
 *   Append a `Set-Cookie` header (or use the framework's native cookie
 *   API where available, e.g. Fastify's `reply.setCookie`).
 * @property {(status: number, body: unknown, extraHeaders?: Record<string, string>) => unknown} json
 *   Terminal response with a JSON body. Returns whatever the framework
 *   expects the middleware to return (Express/Fastify: undefined).
 * @property {(status: number, extraHeaders?: Record<string, string>) => unknown} noContent
 *   Terminal response with no body.
 * @property {() => string | undefined} ip
 *   Best-effort client IP (frameworks resolve this differently).
 * @property {() => unknown} rawReq
 *   Escape hatch for user callbacks (`keyGenerator`, `tokenFromRequest`)
 *   that expect the framework-native request object.
 * @property {() => unknown} rawRes
 *   Escape hatch for `onDenied`.
 * @property {() => boolean} responded
 *   True once the response has been sent or ended.
 * @property {(key: string, value: unknown) => void} decorate
 *   Attach state to the request/context for later handlers
 *   (e.g. `req.csrfToken = () => ...`).
 */

async function _rawExtractCsrf(csrf, ctx) {
  if (isFunction(csrf.tokenFromRequest)) {
    return csrf.tokenFromRequest(ctx.rawReq());
  }
  const h = ctx.getHeader(csrf.headerName);
  if (isString(h) && h.length > 0) {
    return h;
  }
  // Express/Fastify both hand back an already-parsed body; await
  // uniformly in case a custom AdapterContext resolves it lazily.
  const body = await ctx.body();
  if (isObject(body)) {
    const v = /** @type {Record<string, unknown>} */ (body)[csrf.formField];
    if (isString(v) && v.length > 0) {
      return v;
    }
  }
  return undefined;
}

/**
 * Apply the response-header map. Returns nothing (never terminates).
 *
 * @param {ReadonlyArray<[string, string]>} entries  From `Object.entries(buildHeaders(...))`.
 * @param {AdapterContext} ctx
 */
export async function runHeaders(entries, ctx) {
  for (const [k, v] of entries) {
    ctx.setHeaderIfAbsent(k, v);
  }
}

/**
 * Join the framework's scheme and host into an origin. A host that carries
 * anything beyond `host[:port]` (userinfo, path, query) yields `undefined`, so
 * it can never compare equal to an `Origin` header.
 *
 * @param {string | undefined} protocol
 * @param {string | undefined} host
 * @returns {string | undefined}
 */
export function requestOrigin(protocol, host) {
  if (!isString(protocol) || !isString(host) || /[\s/\\?#@]/.test(host)) {
    return undefined;
  }
  return `${protocol}://${host}`;
}

/**
 * A request whose `Origin` is the server's own origin is not cross-origin: it
 * passes through with no CORS headers, whatever the allowlist says. Browsers
 * send `Origin` on same-origin POST / `fetch`, so the allowlist alone would
 * refuse the app's own pages.
 *
 * @param {ReturnType<typeof buildCorsCheck>} corsCheck
 * @param {AdapterContext} ctx
 * @param {ReadonlyArray<[string, string]> | null} [staticHeaders]
 *   Response-header map to fold into a preflight response so a preflight
 *   also carries the security headers the caller expects on every reply.
 * @returns {Promise<unknown>}   Response value (truthy → terminated) or null.
 */
export async function runCors(corsCheck, ctx, staticHeaders = null) {
  const origin = ctx.getHeader('origin');
  if (origin && isSameOrigin(origin, ctx.ownOrigin())) {
    // Still keyed on Origin: a shared cache must not replay this CORS-less
    // response to a cross-origin caller.
    ctx.setHeader('Vary', 'Origin');
    return null;
  }
  const verdict = corsCheck({
    method: ctx.method(),
    origin,
    requestMethod: ctx.getHeader('access-control-request-method'),
    requestHeaders: ctx.getHeader('access-control-request-headers'),
  });
  const d = verdict && isFunction(verdict.then) ? await verdict : verdict;
  if (d.preflight) {
    const merged = { ...d.headers };
    if (staticHeaders) {
      for (const [k, v] of staticHeaders) {
        merged[k] = merged[k] ?? v;
      }
    }
    return ctx.noContent(d.status ?? 204, merged);
  }
  for (const [k, v] of Object.entries(d.headers)) {
    ctx.setHeader(k, v);
  }
  if (!d.allowed && origin) {
    return ctx.json(403, { error: 'ForbiddenOrigin' });
  }
  return null;
}

const MISSING_KEY = '__unattributed__';

/**
 * The default rate-limit key: the client IP, with IPv6 addresses reduced to
 * their `/subnet` prefix (IPv4-mapped IPv6 is treated as IPv4).
 *
 * @param {string | undefined} ip
 * @param {number} subnet
 * @returns {string | undefined}
 */
export function ipKey(ip, subnet) {
  if (!isString(ip) || ip.length === 0) {
    return undefined;
  }
  const addr = ip.replace(/%.*$/, '');
  const mapped = addr.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (mapped) {
    return mapped[1];
  }
  if (isIP(addr) !== 6) {
    return addr;
  }
  const groups = expandIpv6(addr);
  let bits = subnet;
  const out = groups.map(group => {
    const keep = Math.max(0, Math.min(16, bits));
    bits -= 16;
    const mask = keep === 0 ? 0 : (0xffff << (16 - keep)) & 0xffff;
    return (group & mask).toString(16);
  });
  return `${out.join(':')}/${subnet}`;
}

/**
 * @param {string} addr  a valid IPv6 address
 * @returns {number[]}    eight 16-bit groups
 */
function expandIpv6(addr) {
  let text = addr;
  // An embedded dotted IPv4 tail (e.g. ::1.2.3.4) becomes two groups.
  const v4 = text.match(/(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number);
    text = `${text.slice(0, -v4[0].length)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = text.split('::');
  const left = head ? head.split(':') : [];
  const right = tail !== undefined && tail.length > 0 ? tail.split(':') : [];
  const fill = tail === undefined ? [] : new Array(8 - left.length - right.length).fill('0');
  return [...left, ...fill, ...right].map(h => Number.parseInt(h, 16));
}

const secondsUntil = date => Math.max(0, Math.ceil((date.getTime() - Date.now()) / 1000));

/**
 * @param {AdapterContext} ctx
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

/**
 * @param {ReturnType<typeof normalizeRateLimit>} rateLimit
 * @param {AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
export async function runRateLimit(rateLimit, ctx) {
  // A keyGenerator that looks the client up (API key, session) is async;
  // awaiting it keeps a Promise from being read as a missing key.
  let key = rateLimit.keyGenerator ? await rateLimit.keyGenerator(ctx.rawReq()) : ipKey(ctx.ip(), rateLimit.ipv6Subnet);
  if (!isString(key) || key.length === 0) {
    // Fail closed: a request we cannot attribute is still limited.
    if (rateLimit.onMissingKey === 'deny') {
      return ctx.json(429, { error: 'RateLimited', message: 'Request could not be attributed to a client' });
    }
    key = MISSING_KEY;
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
    throw err;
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

/**
 * @param {ReturnType<typeof normalizeCsrf>} csrf
 * @param {AdapterContext} ctx
 * @returns {unknown}  `undefined` when the token still has to decide.
 */
function checkFetchMetadata(csrf, ctx) {
  if (!csrf.fetchMetadata) {
    return undefined;
  }
  // Browser-controlled: page script cannot set or forge it.
  const site = ctx.getHeader('sec-fetch-site');
  if (site === 'same-origin' || site === 'none') {
    return null;
  }
  if (site === 'cross-site') {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return undefined;
}

/**
 * @param {ReturnType<typeof normalizeCsrf>} csrf
 * @param {AdapterContext} ctx
 * @returns {string | undefined}
 */
function sessionIdOf(csrf, ctx) {
  const id = csrf.getSessionId(ctx.rawReq());
  if (id && isFunction(id.then)) {
    throw invalidArgument('csrf.getSessionId must be synchronous');
  }
  return isString(id) && id.length > 0 ? id : undefined;
}

/**
 * Session-bound tokens: nothing is stored, so there is no cookie to issue.
 *
 * @param {ReturnType<typeof normalizeCsrf>} csrf
 * @param {AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
async function runSessionCsrf(csrf, ctx) {
  ctx.decorate('csrfToken', () => {
    // Looked up per call: the handler may have just created or rotated the session.
    const id = sessionIdOf(csrf, ctx);
    if (id === undefined) {
      return undefined;
    }
    ctx.setHeaderIfAbsent('Cache-Control', 'private, no-store');
    return csrfGenerateForSession(id, csrf.secret);
  });

  if (csrf.ignoreMethods.has(ctx.method().toUpperCase())) {
    return null;
  }
  const decided = checkFetchMetadata(csrf, ctx);
  if (decided !== undefined) {
    return decided;
  }
  const id = sessionIdOf(csrf, ctx);
  const submitted = await _rawExtractCsrf(csrf, ctx);
  if (id === undefined || !submitted || !csrfVerifyForSession(submitted, id, csrf.secret)) {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return null;
}

/**
 * @param {ReturnType<typeof normalizeCsrf>} csrf
 * @param {AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
export async function runCsrf(csrf, ctx) {
  if (csrf.getSessionId) {
    return runSessionCsrf(csrf, ctx);
  }
  const cookies = ctx.cookies();
  const cookieToken = cookies[csrf.cookieName];

  let pending = null;
  const scheduleSetCookie = value => {
    ctx.setCookie(csrf.cookieName, value, csrf.cookieOptions);
    // A cached copy of this response would hand one visitor's token to the next.
    ctx.setHeaderIfAbsent('Cache-Control', 'private, no-store');
  };
  ctx.decorate('csrfToken', () => {
    // A cookie the caller already holds and whose HMAC checks out is reused,
    // so a second page render does not invalidate forms open in other tabs.
    if (!pending && cookieToken && verifyCsrfPair(csrf, cookieToken, cookieToken)) {
      return cookieToken;
    }
    if (!pending) {
      pending = issueCsrfToken(csrf);
      scheduleSetCookie(pending);
    }
    return pending;
  });

  if (csrf.ignoreMethods.has(ctx.method().toUpperCase())) {
    if (!cookieToken) {
      const t = issueCsrfToken(csrf);
      scheduleSetCookie(t);
      pending = t;
    }
    return null;
  }

  const decided = checkFetchMetadata(csrf, ctx);
  if (decided !== undefined) {
    return decided;
  }

  const submitted = await _rawExtractCsrf(csrf, ctx);
  if (!cookieToken || !submitted || !verifyCsrfPair(csrf, cookieToken, submitted)) {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return null;
}
