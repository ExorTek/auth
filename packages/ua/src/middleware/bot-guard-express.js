import { botDeniedBody, normalizeBotGuardOptions, runBotGuard } from './core.js';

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

  return function botGuardMiddleware(req, res, next) {
    const { bot, blocked } = runBotGuard(req.headers['user-agent'], opts);
    if (!bot) {
      next();
      return;
    }

    if (blocked) {
      if (opts.onBlocked) {
        opts.onBlocked(bot, req);
      }
      res.writeHead(opts.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(botDeniedBody(bot)));
      return;
    }

    if (opts.onAllowed) {
      opts.onAllowed(bot, req);
    }
    next();
  };
}
