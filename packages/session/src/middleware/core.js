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
    revoked.catch(() => {});
    return revoked;
  };
  return { setSessionCookie, clearSessionCookie };
}
