import { mergeVary, sendNodeJson } from '@exortek/shared/http';
import { botDeniedBody, normalizeUaOptions, runUa } from './core.js';

/** @typedef {import('./core.js').UAMiddlewareOptions} UAMiddlewareOptions */

/**
 * Express middleware that parses the User-Agent and attaches
 * the result to `req.ua` (configurable via `options.attach`).
 *
 *   import { uaMiddleware } from '@exortek/ua/middleware/express';
 *
 *   // Route-level (recommended)
 *   app.get('/', uaMiddleware(), (req, res) => {
 *     console.log(req.ua.browser.name); // 'Chrome'
 *     console.log(req.ua.bot);          // null or { name, type, category }
 *   });
 *
 *   // Or global
 *   app.use(uaMiddleware());
 *
 * @param {UAMiddlewareOptions} [options]
 * @returns {Function}
 */
export function uaMiddleware(options) {
  const opts = normalizeUaOptions(options);

  return function uaParser(/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) {
    if (opts.sendAcceptCH && opts.clientHints) {
      res.setHeader('Accept-CH', opts.hintsValue);
      if (res.appendHeader) {
        res.appendHeader('Vary', opts.hintsValue);
      } else {
        res.setHeader('Vary', mergeVary(res.getHeader?.('Vary'), opts.hintsValue));
      }
    }

    const { result, bot, denied } = runUa(req.headers, opts, req);
    if (denied) {
      sendNodeJson(res, 403, botDeniedBody(/** @type {import('../bots.js').BotInfo} */ (bot)));
      return;
    }

    req[opts.attach] = result;
    next();
  };
}
