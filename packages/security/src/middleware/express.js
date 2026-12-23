import { appendSetCookieExpress, mergeVary, readHeader } from '@exortek/shared/http';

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
 * Behind a load balancer, set `app.set('trust proxy', N)` to the number of
 * proxies in front of Node (or to their addresses), otherwise `req.ip`
 * reports the proxy IP and rate-limit buckets collapse. Never use `true`:
 * it returns the left-most `X-Forwarded-For` entry, which the client
 * writes, so every request can choose its own rate-limit bucket.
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
  const put = (/** @type {string} */ name, /** @type {string} */ value) => {
    res.setHeader(name, name.toLowerCase() === 'vary' ? mergeVary(res.getHeader('Vary'), value) : value);
  };
  /** @type {Map<string, string> | null} */
  let atSend = null;
  // Every response, explicit writeHead or implicit header write alike,
  // passes through res.writeHead, so it is wrapped once, on first use.
  const setHeaderAtSend = (/** @type {string} */ name, /** @type {string} */ value) => {
    res.setHeader(name, value);
    if (!atSend) {
      atSend = new Map();
      const writeHead = res.writeHead;
      const forced = atSend;
      /** @this {any} */
      res.writeHead = function writeHeadWithForced(/** @type {unknown[]} */ ...args) {
        if (!this.headersSent) {
          for (const [n, v] of forced) {
            this.setHeader(n, v);
          }
        }
        return writeHead.apply(this, args);
      };
    }
    atSend.set(name, value);
  };
  return {
    method: () => req.method,
    getHeader: name => readHeader(req.headers, name),
    ownOrigin: () => requestOrigin(req.protocol, expressHost(req)),
    cookies: () => req.cookies ?? parseCookies(req.headers.cookie),
    body: () => req.body,
    setHeader: put,
    setHeaderIfAbsent: (name, value) => {
      if (!res.getHeader(name)) {
        res.setHeader(name, value);
      }
    },
    setHeaderAtSend,
    setCookie: (name, value, opts) => {
      appendSetCookieExpress(res, serializeCookie(name, value, opts));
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

/**
 * @param {(ctx: import('./core.js').AdapterContext) => Promise<unknown>} runner
 */
function wrap(runner) {
  return async function mw(
    /** @type {any} */ req,
    /** @type {any} */ res,
    /** @type {(err?: unknown) => void} */ next,
  ) {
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

/**
 * Only-headers middleware.
 *
 * @param {import('../headers/index.js').HeadersOptions} [options]
 */
export function headersMiddleware(options) {
  const entries = Object.entries(buildHeaders(options ?? {}));
  return wrap(async ctx => runHeaders(entries, ctx));
}

/**
 * Only-CORS middleware.
 *
 * @param {import('../cors/index.js').CorsOptions} [options]
 */
export function corsMiddleware(options) {
  const check = buildCorsCheck(options);
  return wrap(async ctx => runCors(check, ctx));
}

/**
 * Only-CSRF middleware.
 *
 * @param {import('./core.js').CsrfMiddlewareOptions} options
 */
export function csrfMiddleware(options) {
  const csrf = normalizeCsrf(options);
  return wrap(async ctx => runCsrf(csrf, ctx));
}

/**
 * Only rate-limit middleware.
 *
 * @param {import('./core.js').RateLimitMiddlewareOptions} options
 */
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
