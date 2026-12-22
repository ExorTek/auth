import { mergeVary } from '@exortek/shared/http';
import { isArray } from '@exortek/shared/predicates';
import { fastifyPlugin } from '@exortek/shared/fastify-plugin';
import {
  normalizeUmbrella,
  normalizeCsrf,
  normalizeRateLimit,
  parseCookies,
  buildCorsCheck,
  buildHeaders,
  runCors,
  runRateLimit,
  runCsrf,
  requestOrigin,
} from './core.js';
import { SecurityError, ErrorCode } from '../internal/errors.js';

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

/**
 * Build the framework-neutral `AdapterContext` from Fastify's
 * `(request, reply)`. Runners in `core.js` do the actual work.
 *
 * @param {any} request
 * @param {any} reply
 * @returns {import('./core.js').AdapterContext}
 */
function makeFastifyContext(request, reply) {
  // `Vary` accumulates: an earlier hook's value must survive.
  const put = (name, value) => {
    reply.header(name, name.toLowerCase() === 'vary' ? mergeVary(reply.getHeader('Vary'), value) : value);
  };
  return {
    method: () => request.method,
    getHeader: name => {
      const v = request.headers[name.toLowerCase()];
      return isArray(v) ? v[0] : v;
    },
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
    setCookie: (name, value, opts) => {
      reply.setCookie(name, value, opts);
    },
    json: (status, body, extraHeaders) => {
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      reply.code(status).send(body);
      return true;
    },
    noContent: (status, extraHeaders) => {
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          put(k, v);
        }
      }
      reply.code(status).send();
      return true;
    },
    responded: () => reply.sent,
    ip: () => request.ip,
    rawReq: () => request,
    rawRes: () => reply,
    decorate: (key, value) => {
      request[key] = value;
    },
  };
}

function attachRunner(fastify, runner, hookName = 'onRequest') {
  fastify.addHook(hookName, async (request, reply) => {
    const ctx = makeFastifyContext(request, reply);
    await runner(ctx);
  });
}

/** Only-CORS plugin. */
export const corsPlugin = fastifyPlugin(
  async function corsPluginImpl(fastify, options) {
    const check = buildCorsCheck(options);
    attachRunner(fastify, ctx => runCors(check, ctx));
  },
  { name: '@exortek/security/cors', fastify: '>=4' },
);

/** Only-headers plugin. */
export const headersPlugin = fastifyPlugin(
  async function headersPluginImpl(fastify, options) {
    const map = buildHeaders(options ?? {});
    if (Object.keys(map).length === 0) {
      return;
    }
    const entries = Object.entries(map);
    fastify.addHook('onSend', async (_req, reply, payload) => {
      for (const [k, v] of entries) {
        if (!reply.hasHeader(k)) {
          reply.header(k, v);
        }
      }
      return payload;
    });
  },
  { name: '@exortek/security/headers', fastify: '>=4' },
);

/** Only-CSRF plugin. Requires `@fastify/cookie`. */
export const csrfPlugin = fastifyPlugin(
  async function csrfPluginImpl(fastify, options) {
    const csrf = normalizeCsrf(options);
    if (!fastify.hasPlugin('@fastify/cookie')) {
      throw new SecurityError(
        ErrorCode.INVALID_ARGUMENT,
        "@exortek/security: csrf requires '@fastify/cookie' to be registered first. Do `await app.register(import('@fastify/cookie'))` before enabling CSRF.",
      );
    }
    // preHandler, not onRequest: the form-field token lives in the body,
    // which Fastify has not parsed yet during onRequest.
    attachRunner(fastify, ctx => runCsrf(csrf, ctx), 'preHandler');
  },
  { name: '@exortek/security/csrf', fastify: '>=4' },
);

/** Only rate-limit plugin. */
export const rateLimitPlugin = fastifyPlugin(
  async function rateLimitPluginImpl(fastify, options) {
    const rl = normalizeRateLimit(options);
    attachRunner(fastify, ctx => runRateLimit(rl, ctx));
  },
  { name: '@exortek/security/rate-limit', fastify: '>=4' },
);

/**
 * Umbrella plugin — headers + cors + csrf + rate-limit in one register.
 * Each concern is opt-in (`false` disables). See the individual plugins
 * above if you want to compose them yourself.
 *
 * @param {import('fastify').FastifyInstance} fastify
 * @param {import('./core.js').SecurityMiddlewareOptions} options
 */
export const securityPlugin = fastifyPlugin(
  async function securityPluginImpl(fastify, options) {
    const cfg = normalizeUmbrella(options);
    const headersEntries = cfg.responseHeaders ? Object.entries(cfg.responseHeaders) : null;

    if (headersEntries) {
      fastify.addHook('onSend', async (_req, reply, payload) => {
        for (const [k, v] of headersEntries) {
          if (!reply.hasHeader(k)) {
            reply.header(k, v);
          }
        }
        return payload;
      });
    }

    if (cfg.corsCheck) {
      attachRunner(fastify, ctx => runCors(cfg.corsCheck, ctx, headersEntries));
    }
    if (cfg.rateLimit) {
      attachRunner(fastify, ctx => runRateLimit(cfg.rateLimit, ctx));
    }
    if (cfg.csrf) {
      if (!fastify.hasPlugin('@fastify/cookie')) {
        throw new SecurityError(
          ErrorCode.INVALID_ARGUMENT,
          "@exortek/security: csrf requires '@fastify/cookie' to be registered first. Do `await app.register(import('@fastify/cookie'))` before enabling CSRF.",
        );
      }
      attachRunner(fastify, ctx => runCsrf(cfg.csrf, ctx), 'preHandler');
    }
  },
  { name: '@exortek/security', fastify: '>=4' },
);

export default securityPlugin;
