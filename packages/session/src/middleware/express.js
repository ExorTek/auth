import { appendSetCookieHeader } from '@exortek/shared/http';
import { isObject, isFunction } from '@exortek/shared/predicates';

import { createSessionManager } from '../manager.js';

/**
 * Express middleware factory. Populates:
 *
 *   - `req.session`   — the current `Session` or `null`
 *   - `req.sessions`  — the manager, for handlers to call `rotate`, etc.
 *   - `res.setSessionCookie(cookie)` — one-liner to install a token
 *   - `res.clearSessionCookie()`     — one-liner to install a delete-cookie
 *
 * @param {import('../manager.js').SessionManagerConfig | ReturnType<typeof createSessionManager>} configOrManager
 * @returns {{ manager, middleware }}
 */
export function sessionMiddleware(configOrManager) {
  const sessions =
    isObject(configOrManager) && isFunction(configOrManager.issue)
      ? configOrManager
      : createSessionManager(configOrManager);

  const middleware = async function (req, res, next) {
    try {
      req.sessions = sessions;
      req.session = await sessions.verify(req);
      res.setSessionCookie = value => {
        res.setHeader('Set-Cookie', appendSetCookieHeader(res.getHeader('Set-Cookie'), value));
      };
      // The delete-cookie does not depend on the store, so it is written
      // before anything is awaited: `res.clearSessionCookie(); res.json(...)`
      // without an await then cannot touch headers after the response is
      // sent. Revocation runs after it; callers who await see its failure,
      // and an un-awaited failure is observed here so it cannot take the
      // process down as an unhandled rejection.
      res.clearSessionCookie = () => {
        res.setHeader('Set-Cookie', appendSetCookieHeader(res.getHeader('Set-Cookie'), sessions.deleteCookie()));
        const revoked = sessions.revoke(req);
        revoked.catch(() => {});
        return revoked;
      };
      next();
    } catch (err) {
      next(err);
    }
  };
  return { manager: sessions, middleware };
}

export default sessionMiddleware;
