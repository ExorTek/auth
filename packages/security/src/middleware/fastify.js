import { appendSetCookieFastify, mergeVary, readHeader } from '@exortek/shared/http';
import { isFunction } from '@exortek/shared/predicates';
import { definePlugin } from '@exortek/shared/fastify-adapter';
import {
  normalizeUmbrella,
  normalizeCsrf,
  normalizeRateLimit,
  parseCookies,
  serializeCookie,
  buildCorsCheck,
  buildHeaders,
  runCors,
  runRateLimit,
  runCsrf,
  requestOrigin,
} from './core.js';

/*
 * Fastify adapter. Each concern is exposed both as its own plugin
 * (`headersPlugin`, `corsPlugin`, `csrfPlugin`, `rateLimitPlugin`) and as
 * part of the umbrella `securityPlugin(options)`. All bypass Fastify's
 * per-plugin encapsulation via `skip-override`.
 *
 * Usage:
 *   import { securityPlugin, corsPlugin } from '@exortek/security/fastify'
 *
 *   // Just CORS
 *   await app.register(corsPlugin, { origin: ['https://app.example.com'] })
 *
 *   // Full stack
 *   await app.register(securityPlugin, {
 *     headers: {...}, cors: {...}, csrf: { secret }, rateLimit: { limiter },
 *   })
 */

// Headers an `onSend` hook sets again as the response goes out.
const AT_SEND = Symbol('exortek.security.atSend');

/**
 * @param {import('fastify').FastifyInstance} fastify
 */
function decorateCsrfToken(fastify) {
  // Declared up front so every request object has the same shape.
  if (!fastify.hasRequestDecorator('csrfToken')) {
    fastify.decorateRequest('csrfToken', null);
  }
}

/**
 * Re-apply the headers a runner asked to keep, over whatever the handler
 * set. Registered once per plugin that may ask.
 *
 * @param {import('fastify').FastifyInstance} fastify
 */
function attachAtSendHeaders(fastify) {
  fastify.addHook('onSend', async (_req, reply, payload) => {
    const forced = /** @type {Map<string, string> | undefined} */ (/** @type {any} */ (reply)[AT_SEND]);
    if (forced) {
      for (const [name, value] of forced) {
        reply.header(name, value);
      }
    }
    return payload;
  });
}

/**
 * Build the framework-neutral `AdapterContext` from Fastify's
 * `(request, reply)`. Runners in `core.js` do the actual work.
 *
 * @param {any} request
 * @param {any} reply
 * @returns {import('./core.js').AdapterContext}
 */
function makeFastifyContext(request, reply) {
  // `reply.sent` turns true only once the response has ended, which slow
  // `onSend` hooks delay. Record a send as soon as it starts, including one
  // made by a caller's `onDenied` on the raw reply, so the runner never
  // answers a second time.
  let answered = false;
  let tracking = false;
  const trackSend = () => {
    if (!tracking) {
      tracking = true;
      const send = reply.send;
      /** @this {any} */
      reply.send = function trackedSend(/** @type {unknown[]} */ ...args) {
        answered = true;
        return send.apply(this, args);
      };
    }
    return reply;
  };
  // `Vary` accumulates: an earlier hook's value must survive.
  const put = (/** @type {string} */ name, /** @type {string} */ value) => {
    reply.header(name, name.toLowerCase() === 'vary' ? mergeVary(reply.getHeader('Vary'), value) : value);
  };
  return {
    method: () => request.method,
    getHeader: name => readHeader(request.headers, name),
    // Fastify 5 has `host` (with port); on Fastify 4 `hostname` carries it.
    // Both honour `trustProxy`.
    ownOrigin: () => requestOrigin(request.protocol, request.host ?? request.hostname),
    cookies: () => request.cookies ?? parseCookies(request.headers.cookie),
    body: () => request.body,
    setHeader: put,
    setHeaderIfAbsent: (name, value) => {
      if (!reply.hasHeader(name)) {
        reply.header(name, value);
      }
    },
    // `@fastify/cookie` is optional. Without it, Fastify appends each
    // `set-cookie` header to the ones already set.
    setHeaderAtSend: (name, value) => {
      reply.header(name, value);
      (reply[AT_SEND] ??= new Map()).set(name, value);
    },
    setCookie: (name, value, opts) => {
      if (isFunction(reply.setCookie)) {
        reply.setCookie(name, value, opts);
      } else {
        appendSetCookieFastify(reply, serializeCookie(name, value, opts));
      }
    },
    json: (status, body, extraHeaders) => {
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      answered = true;
      reply.code(status).send(body);
      return true;
    },
    noContent: (status, extraHeaders) => {
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      answered = true;
      reply.code(status).send();
      return true;
    },
    responded: () => answered || reply.sent,
    ip: () => request.ip,
    rawReq: () => request,
    rawRes: trackSend,
    decorate: (key, value) => {
      request[key] = value;
    },
  };
}

/**
 * @param {import('fastify').FastifyInstance} fastify
 * @param {(ctx: import('./core.js').AdapterContext) => Promise<unknown>} runner
 * @param {'onRequest' | 'preHandler'} [hookName]
 */
function attachRunner(fastify, runner, hookName = 'onRequest') {
  fastify.addHook(hookName, async (request, reply) => {
    const ctx = makeFastifyContext(request, reply);
    // A runner returns a truthy value once it has answered. An async hook
    // that answers must return the reply: otherwise Fastify goes on to the
    // next hook and the route handler while `onSend` hooks still hold the
    // response, and `reply.sent` stays false until the response has ended.
    if (await runner(ctx)) {
      return reply;
    }
    return undefined;
  });
}

/**
 * Add static response headers on `onSend`, keeping any the route already set.
 *
 * @param {import('fastify').FastifyInstance} fastify
 * @param {Array<[string, string]>} entries
 */
function attachHeaders(fastify, entries) {
  fastify.addHook('onSend', async (_req, reply, payload) => {
    for (const [k, v] of entries) {
      if (!reply.hasHeader(k)) {
        reply.header(k, v);
      }
    }
    return payload;
  });
}

/** Only-CORS plugin. */
export const corsPlugin = definePlugin(async function corsPluginImpl(
  /** @type {import('fastify').FastifyInstance} */ fastify,
  /** @type {import('../cors/index.js').CorsOptions | undefined} */ options,
) {
  const check = buildCorsCheck(options);
  attachRunner(fastify, ctx => runCors(check, ctx));
}, '@exortek/security/cors');

/** Only-headers plugin. */
export const headersPlugin = definePlugin(async function headersPluginImpl(
  /** @type {import('fastify').FastifyInstance} */ fastify,
  /** @type {import('../headers/index.js').HeadersOptions | undefined} */ options,
) {
  const map = buildHeaders(options ?? {});
  if (Object.keys(map).length === 0) {
    return;
  }
  attachHeaders(fastify, Object.entries(map));
}, '@exortek/security/headers');

/** Only-CSRF plugin. Uses `@fastify/cookie` when registered; it is not required. */
export const csrfPlugin = definePlugin(async function csrfPluginImpl(
  /** @type {import('fastify').FastifyInstance} */ fastify,
  /** @type {import('./core.js').CsrfMiddlewareOptions} */ options,
) {
  const csrf = normalizeCsrf(options);
  decorateCsrfToken(fastify);
  attachAtSendHeaders(fastify);
  // preHandler, not onRequest: the form-field token lives in the body,
  // which Fastify has not parsed yet during onRequest.
  attachRunner(fastify, ctx => runCsrf(csrf, ctx), 'preHandler');
}, '@exortek/security/csrf');

/** Only rate-limit plugin. */
export const rateLimitPlugin = definePlugin(async function rateLimitPluginImpl(
  /** @type {import('fastify').FastifyInstance} */ fastify,
  /** @type {import('./core.js').RateLimitMiddlewareOptions} */ options,
) {
  const rl = normalizeRateLimit(options);
  attachRunner(fastify, ctx => runRateLimit(rl, ctx), rl.hook);
}, '@exortek/security/rate-limit');

/**
 * Umbrella plugin — headers + cors + csrf + rate-limit in one register.
 * Each concern is opt-in (`false` disables). See the individual plugins
 * above if you want to compose them yourself.
 *
 * @param {import('fastify').FastifyInstance} fastify
 * @param {import('./core.js').SecurityMiddlewareOptions} options
 */
export const securityPlugin = definePlugin(async function securityPluginImpl(
  /** @type {import('fastify').FastifyInstance} */ fastify,
  /** @type {import('./core.js').SecurityMiddlewareOptions} */ options,
) {
  const cfg = normalizeUmbrella(options);
  const headersEntries = cfg.responseHeaders ? Object.entries(cfg.responseHeaders) : null;

  if (headersEntries) {
    attachHeaders(fastify, headersEntries);
  }

  const { corsCheck, rateLimit, csrf } = cfg;
  if (corsCheck) {
    attachRunner(fastify, ctx => runCors(corsCheck, ctx, headersEntries));
  }
  if (rateLimit) {
    attachRunner(fastify, ctx => runRateLimit(rateLimit, ctx), rateLimit.hook);
  }
  if (csrf) {
    decorateCsrfToken(fastify);
    attachAtSendHeaders(fastify);
    attachRunner(fastify, ctx => runCsrf(csrf, ctx), 'preHandler');
  }
}, '@exortek/security');

export default securityPlugin;
