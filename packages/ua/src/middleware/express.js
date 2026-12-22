import { mergeVary } from '@exortek/shared/http';
import { ACCEPT_CH, VARY_CH } from '../index.js';
import { botDeniedBody, normalizeUaOptions, runUa } from './core.js';

/** @typedef {import('./core.js').UAMiddlewareOptions} UAMiddlewareOptions */

/**
 * Express middleware that parses the User-Agent and attaches
 * the result to `req.ua` (configurable via `options.property`).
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

  return function uaParser(req, res, next) {
    if (opts.sendAcceptCH && opts.clientHints) {
      res.setHeader('Accept-CH', ACCEPT_CH);
      if (res.appendHeader) {
        res.appendHeader('Vary', VARY_CH);
      } else {
        res.setHeader('Vary', mergeVary(res.getHeader?.('Vary'), VARY_CH));
      }
    }

    const { result, bot, denied } = runUa(req.headers, opts, req);
    if (denied) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(botDeniedBody(bot)));
      return;
    }

    req[opts.property] = result;
    next();
  };
}
