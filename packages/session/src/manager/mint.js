/**
 * The tail every new session shares: seal the token for a stored record and
 * build the public session and Set-Cookie value.
 */

import { encodeToken } from '../token.js';
import { computeFingerprint } from '../fingerprint.js';
import { projectSession } from './project.js';

/**
 * The sealed cookie carries only what `verify()` reads — sid (store lookup
 * key), iat/exp (transport-level expiry), fp (fingerprint binding) and imp.
 * uid/claims live in the record; duplicating them would bloat the cookie
 * toward the 4 KB limit and go stale the moment `store.update()` changes them.
 *
 * @param {import('./types.js').ManagerContext} ctx
 * @param {import('./types.js').SessionRecord} record
 * @param {{ req?: any, now: number, imp?: string, persistent?: boolean }} options
 *   `persistent` keeps the cookie past the browser session (`Max-Age`).
 * @returns {import('./types.js').IssueResult}
 */
export function mintSession(ctx, record, { req, now, imp, persistent = false }) {
  /** @type {import('../token.js').SessionTokenPayload} */
  const payload = { sid: record.sid, iat: record.issuedAt, exp: record.expiresAt };
  if (imp !== undefined) {
    payload.imp = imp;
  }
  const fp = req && ctx.bindTo ? computeFingerprint(req, ctx.bindTo) : undefined;
  if (fp) {
    payload.fp = fp;
  }
  const token = encodeToken(payload, ctx.secret[0], { now });
  const maxAge = Math.max(1, Math.floor((record.expiresAt - now) / 1000));
  return {
    token,
    cookie: ctx.cookieFor(token, persistent ? { maxAge } : {}),
    session: projectSession(record),
  };
}
