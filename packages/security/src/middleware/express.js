import { appendSetCookieHeader, mergeVary } from '@exortek/shared/http';
import { isArray, isFunction } from '@exortek/shared/predicates';

import {
  normalizeUmbrella,
  normalizeCsrf,
  normalizeRateLimit,
  parseCookies,
  serializeCookie,
  buildCorsCheck,
  buildHeaders,
  runHeaders,
  runCors,
  runRateLimit,
  runCsrf,
  requestOrigin,
} from './core.js';

/*
 * Express adapter. Each concern is exposed as its own middleware factory:
 *   headersMiddleware, corsMiddleware, csrfMiddleware, rateLimitMiddleware,
 * plus the bundle:
 *   securityMiddleware.
 *
 * Enable `app.set('trust proxy', true)` if you sit behind a load balancer,
 * otherwise `req.ip` reports the proxy IP and rate-limit buckets collapse.
 */

/**
 * `Host` including its port, preferring `X-Forwarded-Host` only when the app's
 * `trust proxy` setting trusts the peer. This is Express 5's `req.host`;
 * Express 4's drops the port, which an origin comparison needs.
 *
 * @param {any} req
 * @returns {string | undefined}
 */
function expressHost(req) {
  const trust = req.app?.get('trust proxy fn');
  const forwarded = trust?.(req.socket.remoteAddress, 0) ? req.headers['x-forwarded-host'] : undefined;
  return forwarded ? String(forwarded).split(',')[0].trim() : (req.headers.host ?? req.headers[':authority']);
}

/**
 * Build the framework-neutral `AdapterContext` from Express's
 * `(req, res)`. Runners in `core.js` do the actual work.
 *
 * @param {any} req
 * @param {any} res
 * @returns {import('./core.js').AdapterContext}
 */
function makeExpressContext(req, res) {
  // `Vary` accumulates: an earlier middleware's value must survive.
  const put = (name, value) => {
    res.setHeader(name, name.toLowerCase() === 'vary' ? mergeVary(res.getHeader('Vary'), value) : value);
  };
  const appendResponseCookie = value => {
    // Prefer `appendHeader` (Express 5) so multiple middlewares' Set-Cookie
    // headers don't clobber each other; on Express 4 read the current
    // value and stack via the shared helper so we don't drop a
    // previously-set cookie either.
    if (isFunction(res.appendHeader)) {
      res.appendHeader('Set-Cookie', value);
    } else {
      res.setHeader('Set-Cookie', appendSetCookieHeader(res.getHeader('Set-Cookie'), value));
    }
  };
  return {
    method: () => req.method,
    getHeader: name => {
      const v = req.headers[name.toLowerCase()];
      return isArray(v) ? v[0] : v;
    },
    ownOrigin: () => requestOrigin(req.protocol, expressHost(req)),
    cookies: () => req.cookies ?? parseCookies(req.headers.cookie),
    body: () => req.body,
    setHeader: put,
    setHeaderIfAbsent: (name, value) => {
      if (!res.getHeader(name)) {
        res.setHeader(name, value);
      }
    },
    setCookie: (name, value, opts) => {
      appendResponseCookie(serializeCookie(name, value, opts));
    },
    json: (status, body, extraHeaders) => {
      res.statusCode = status;
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(body));
      return true;
    },
    noContent: (status, extraHeaders) => {
      res.statusCode = status;
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      res.end();
      return true;
    },
    responded: () => res.headersSent || res.writableEnded,
    ip: () => req.ip,
    rawReq: () => req,
    rawRes: () => res,
    decorate: (key, value) => {
      req[key] = value;
    },
  };
}

function wrap(runner) {
  return async function mw(req, res, next) {
    try {
      const ctx = makeExpressContext(req, res);
      const terminated = await runner(ctx);
      if (!terminated) {
        next();
      }
    } catch (err) {
      next(err);
    }
  };
}

/** Only-headers middleware. */
export function headersMiddleware(options) {
  const entries = Object.entries(buildHeaders(options ?? {}));
  return wrap(async ctx => runHeaders(entries, ctx));
}

/** Only-CORS middleware. */
export function corsMiddleware(options) {
  const check = buildCorsCheck(options);
  return wrap(async ctx => runCors(check, ctx));
}

/** Only-CSRF middleware. */
export function csrfMiddleware(options) {
  const csrf = normalizeCsrf(options);
  return wrap(async ctx => runCsrf(csrf, ctx));
}

/** Only rate-limit middleware. */
export function rateLimitMiddleware(options) {
  const rl = normalizeRateLimit(options);
  return wrap(async ctx => runRateLimit(rl, ctx));
}

/**
 * Umbrella middleware — headers + cors + csrf + rate-limit in one `app.use`.
 * Each concern is opt-in; set to `false` to skip. See the individual
 * factories above if you want to compose them yourself.
 *
 * @param {import('./core.js').SecurityMiddlewareOptions} options
 */
export function securityMiddleware(options = {}) {
  const cfg = normalizeUmbrella(options);
  const headersEntries = cfg.responseHeaders ? Object.entries(cfg.responseHeaders) : null;

  return wrap(async ctx => {
    if (headersEntries) {
      await runHeaders(headersEntries, ctx);
    }
    if (cfg.corsCheck) {
      const done = await runCors(cfg.corsCheck, ctx, headersEntries);
      if (done) {
        return done;
      }
    }
    // Rate-limit before CSRF so a firehose of forged tokens gets throttled
    // at the door instead of paying HMAC verification cost per request.
    if (cfg.rateLimit) {
      const done = await runRateLimit(cfg.rateLimit, ctx);
      if (done) {
        return done;
      }
    }
    if (cfg.csrf) {
      const done = await runCsrf(cfg.csrf, ctx);
      if (done) {
        return done;
      }
    }
    return null;
  });
}

export default securityMiddleware;
