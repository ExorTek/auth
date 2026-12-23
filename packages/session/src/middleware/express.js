import { bindCookieHelpers, bindRequestManager, resolveManager } from './core.js';

/**
 * Express middleware factory. Populates:
 *
 *   - `req.session`   — the current `Session` or `null`
 *   - `req.sessions`  — the manager, for handlers to call `rotate`, etc.
 *   - `res.setSessionCookie(cookie)` — one-liner to install a token
 *   - `res.clearSessionCookie()`     — one-liner to install a delete-cookie
 *
 * @param {import('../manager.js').SessionManagerConfig | ReturnType<typeof import('../manager.js').createSessionManager>} configOrManager
 * @returns {{ manager: any, middleware: any }}
 */
export function sessionMiddleware(configOrManager) {
  const sessions = resolveManager(configOrManager);

  const middleware = async function (/** @type {any} */ req, /** @type {any} */ res, /** @type {any} */ next) {
    try {
      req.sessions = bindRequestManager(sessions, req);
      req.session = await sessions.verify(req);
      const helpers = bindCookieHelpers(
        {
          getHeader: () => res.getHeader('Set-Cookie'),
          setHeader: (/** @type {string | string[]} */ value) => res.setHeader('Set-Cookie', value),
        },
        sessions,
        req,
      );
      res.setSessionCookie = helpers.setSessionCookie;
      res.clearSessionCookie = helpers.clearSessionCookie;
      next();
    } catch (err) {
      next(err);
    }
  };
  return { manager: sessions, middleware };
}

export default sessionMiddleware;
