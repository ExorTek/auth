import { fastifyPlugin } from '@exortek/shared/fastify-plugin';
import { mergeVary } from '@exortek/shared/http';
import { botDeniedBody, normalizeUaOptions, runUa } from './core.js';

/** @typedef {import('./core.js').UAMiddlewareOptions} UAPluginOptions */

/**
 * Fastify plugin that parses the User-Agent and attaches
 * the result to `request.ua` (configurable via `options.attach`).
 *
 *   import { uaPlugin } from '@exortek/ua/middleware/fastify';
 *
 *   await app.register(uaPlugin, { detectBots: true });
 *
 *   app.get('/', async (request) => {
 *     console.log(request.ua.browser.name); // 'Chrome'
 *     console.log(request.ua.bot);          // null or { name, type, category }
 *   });
 *
 * @param {import('fastify').FastifyInstance} fastify
 * @param {UAPluginOptions} options
 */
export const uaPlugin = fastifyPlugin(
  async function uaPluginFn(fastify, options) {
    const opts = normalizeUaOptions(options);

    fastify.decorateRequest(opts.attach, null);

    if (opts.sendAcceptCH && opts.clientHints) {
      fastify.addHook('onSend', async (_req, reply, payload) => {
        if (!reply.hasHeader('Accept-CH')) {
          reply.header('Accept-CH', opts.hintsValue);
          reply.header('Vary', mergeVary(reply.getHeader('Vary'), opts.hintsValue));
        }
        return payload;
      });
    }

    fastify.addHook('onRequest', async (request, reply) => {
      const { result, bot, denied } = runUa(request.headers, opts, request);
      if (denied) {
        reply.code(403).send(botDeniedBody(bot));
        return;
      }

      request[opts.attach] = result;
    });
  },
  { name: '@exortek/ua', fastify: '>=4' },
);

export default uaPlugin;
