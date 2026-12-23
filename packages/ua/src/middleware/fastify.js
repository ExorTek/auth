import { definePlugin } from '@exortek/shared/fastify-adapter';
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
export const uaPlugin = definePlugin(async function uaPluginFn(
  /** @type {any} */ fastify,
  /** @type {UAPluginOptions} */ options,
) {
  const opts = normalizeUaOptions(options);

  fastify.decorateRequest(opts.attach, null);

  if (opts.sendAcceptCH && opts.clientHints) {
    fastify.addHook(
      'onSend',
      async (/** @type {any} */ _req, /** @type {any} */ reply, /** @type {unknown} */ payload) => {
        if (!reply.hasHeader('Accept-CH')) {
          reply.header('Accept-CH', opts.hintsValue);
          reply.header('Vary', mergeVary(reply.getHeader('Vary'), opts.hintsValue));
        }
        return payload;
      },
    );
  }

  fastify.addHook('onRequest', async (/** @type {any} */ request, /** @type {any} */ reply) => {
    const { result, bot, denied } = runUa(request.headers, opts, request);
    if (denied) {
      reply.code(403).send(botDeniedBody(/** @type {import('../bots.js').BotInfo} */ (bot)));
      // Returning the reply stops the lifecycle; `reply.sent` stays false
      // until slow `onSend` hooks let the response end.
      return reply;
    }

    request[opts.attach] = result;
    return undefined;
  });
}, '@exortek/ua');

export default uaPlugin;
