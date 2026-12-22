import { sendNodeJson } from '@exortek/shared/http';
import { botDeniedBody, normalizeBotGuardOptions, runBotGuard, verifyClaim } from './core.js';

/** @typedef {import('./core.js').BotGuardOptions} BotGuardOptions */

/**
 * Express middleware that blocks bots by category.
 *
 *   import { botGuard } from '@exortek/ua/middleware/bot-guard';
 *
 *   // Block AI training crawlers
 *   app.use(botGuard({ deny: ['ai-training'] }));
 *
 *   // Block everything except search engines
 *   app.use(botGuard({ denyAll: true, allow: ['search'] }));
 *
 *   // Custom blocking logic
 *   app.use(botGuard({
 *     deny: ['ai-training', 'seo'],
 *     onBlocked(bot, req) {
 *       console.log(`Blocked ${bot.name} (${bot.category})`);
 *     },
 *   }));
 *
 * @param {BotGuardOptions} [options]
 * @returns {Function}
 */
export function botGuard(options) {
  const opts = normalizeBotGuardOptions(options);

  return function botGuardMiddleware(/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) {
    const { bot, blocked } = runBotGuard(req.headers['user-agent'], opts);
    if (!bot) {
      next();
      return;
    }

    const respond = (/** @type {import('../bots.js').BotInfo} */ checked, /** @type {boolean} */ deny) => {
      if (deny) {
        if (opts.onBlocked) {
          opts.onBlocked(checked, req);
        }
        sendNodeJson(res, opts.status, botDeniedBody(checked));
        return;
      }

      if (opts.onAllowed) {
        opts.onAllowed(checked, req);
      }
      next();
    };

    if (opts.verifier && !blocked) {
      verifyClaim(bot, req, opts)
        .then(verdict => respond(verdict.bot, verdict.blocked))
        .catch(next);
      return;
    }
    respond(bot, blocked);
  };
}
