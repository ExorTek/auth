/**
 * Framework-neutral pieces shared by the Express and Fastify adapters.
 * Internal — not a public subpath.
 */

import { appendSetCookieHeader } from '@exortek/shared/http';
import { isObject, isFunction } from '@exortek/shared/predicates';

import { createSessionManager } from '../manager.js';

/**
 * Accept either a ready session manager or the config to build one.
 *
 * @param {import('../manager.js').SessionManagerConfig | ReturnType<typeof createSessionManager>} configOrManager
 * @returns {ReturnType<typeof createSessionManager>}
 */
export function resolveManager(configOrManager) {
  return isObject(configOrManager) && isFunction(/** @type {any} */ (configOrManager).issue)
    ? /** @type {ReturnType<typeof createSessionManager>} */ (configOrManager)
    : createSessionManager(/** @type {import('../manager.js').SessionManagerConfig} */ (configOrManager));
}

/**
 * Build the per-response cookie helpers.
 *
 * @param {{ getHeader: () => any, setHeader: (value: any) => void }} response
 *   Reads and writes the response's `Set-Cookie` header.
 * @param {ReturnType<typeof createSessionManager>} sessions
 * @param {any} req
 * @returns {{ setSessionCookie: (value: string) => void, clearSessionCookie: () => Promise<any> }}
 */
export function bindCookieHelpers({ getHeader, setHeader }, sessions, req) {
  // Multiple Set-Cookie values on one response are legal, so stack the new
  // value onto whatever the response already carries.
  const setSessionCookie = (/** @type {string} */ value) => {
    setHeader(appendSetCookieHeader(getHeader(), value));
  };
  // The delete-cookie does not depend on the store, so it is written
  // before anything is awaited: `res.clearSessionCookie(); res.json(...)`
  // without an await then cannot touch headers after the response is
  // sent. Revocation runs after it; callers who await see its failure,
  // and an un-awaited failure is observed here so it cannot take the
  // process down as an unhandled rejection.
  const clearSessionCookie = () => {
    setSessionCookie(sessions.deleteCookie());
    const revoked = sessions.revoke(req);
    req.session = null;
    revoked.catch(() => {});
    return revoked;
  };
  return { setSessionCookie, clearSessionCookie };
}

/**
 * The manager as a route handler sees it on `req.sessions`. Calls that
 * create, replace or end the request's own session also update
 * `req.session`, so code that reads it later in the same request (a CSRF
 * token for the page rendered right after login, say) sees the session the
 * response is about to set, not the one the request came in with.
 *
 * @param {ReturnType<typeof createSessionManager>} sessions
 * @param {any} req
 * @returns {ReturnType<typeof createSessionManager>}
 */
export function bindRequestManager(sessions, req) {
  /** @param {{ session?: unknown } | null | undefined} result */
  const adopt = result => {
    if (result && result.session) {
      req.session = result.session;
    }
    return result;
  };
  const bound = Object.create(sessions);
  // `issue` takes no request: a handler that issues a session is logging in
  // the client it is answering.
  bound.issue = (/** @type {any[]} */ ...args) => sessions.issue(...args).then(adopt);
  for (const name of /** @type {const} */ (['rotate', 'upgrade', 'impersonate'])) {
    bound[name] = (/** @type {any} */ target, /** @type {any[]} */ ...rest) => {
      const pending = /** @type {(...a: any[]) => Promise<any>} */ (sessions[name])(target, ...rest);
      return target === req ? pending.then(adopt) : pending;
    };
  }
  bound.revoke = (/** @type {any} */ target, /** @type {any[]} */ ...rest) => {
    const pending = sessions.revoke(target, ...rest);
    if (target !== req) {
      return pending;
    }
    return pending.then(result => {
      req.session = null;
      return result;
    });
  };
  return bound;
}
