import { definePlugin } from '@exortek/shared/fastify-adapter';
import { botDeniedBody, normalizeBotGuardOptions, runBotGuard, verifyClaim } from './core.js';

/** @typedef {import('./core.js').BotGuardOptions} BotGuardPluginOptions */

/**
 * Fastify plugin that blocks bots by category.
 *
 *   import { botGuardPlugin } from '@exortek/ua/middleware/bot-guard/fastify';
 *
 *   await app.register(botGuardPlugin, {
 *     deny: ['ai-training', 'seo'],
 *     onBlocked(bot, req) {
 *       console.log(`Blocked ${bot.name}`);
 *     },
 *   });
 *
 * @param {import('fastify').FastifyInstance} fastify
 * @param {BotGuardPluginOptions} options
 */
export const botGuardPlugin = definePlugin(async function botGuardPluginFn(
  /** @type {any} */ fastify,
  /** @type {BotGuardPluginOptions} */ options,
) {
  const opts = normalizeBotGuardOptions(options);

  fastify.addHook('onRequest', async (/** @type {any} */ request, /** @type {any} */ reply) => {
    const decision = runBotGuard(request.headers['user-agent'], opts);
    let { bot, blocked } = decision;
    if (!bot) {
      return;
    }
    if (opts.verifier && !blocked) {
      ({ bot, blocked } = await verifyClaim(bot, request, opts));
    }

    if (blocked) {
      if (opts.onBlocked) {
        opts.onBlocked(bot, request);
      }
      reply.code(opts.status).send(botDeniedBody(bot));
      return reply;
    }

    if (opts.onAllowed) {
      opts.onAllowed(bot, request);
    }
  });
}, '@exortek/ua/bot-guard');

export default botGuardPlugin;
