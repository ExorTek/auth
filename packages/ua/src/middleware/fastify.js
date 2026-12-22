import { fastifyPlugin } from '@exortek/shared/fastify-plugin';
import { mergeVary } from '@exortek/shared/http';
import { ACCEPT_CH, VARY_CH } from '../index.js';
import { botDeniedBody, normalizeUaOptions, runUa } from './core.js';

/** @typedef {import('./core.js').UAMiddlewareOptions} UAPluginOptions */

/**
 * Fastify plugin that parses the User-Agent and attaches
 * the result to `request.ua` (configurable via `options.property`).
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

    fastify.decorateRequest(opts.property, null);

    if (opts.sendAcceptCH && opts.clientHints) {
      fastify.addHook('onSend', async (_req, reply, payload) => {
        if (!reply.hasHeader('Accept-CH')) {
          reply.header('Accept-CH', ACCEPT_CH);
          reply.header('Vary', mergeVary(reply.getHeader('Vary'), VARY_CH));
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

      request[opts.property] = result;
    });
  },
  { name: '@exortek/ua' },
);

export default uaPlugin;
