/** Operations on stored sessions: touch, revoke and list. */

import { isObject } from '@exortek/shared/predicates';

import { assertNonEmptyString } from '../internal/guards.js';
import { fire } from '../internal/events.js';
import { SESSION_CACHE } from '../internal/request.js';
import { decodeToken } from '../token.js';
import { projectSession } from './project.js';
import { cutoffTtlMs, recordUserCutoff } from '../internal/cutoff.js';

/**
 * @param {import('./types.js').ManagerContext} ctx
 * @param {Pick<ReturnType<typeof import('./verify.js').createVerify>, 'verify' | 'extractToken'>} deps
 */
export function createAccess(ctx, { verify, extractToken }) {
  const { store, events, secret, deleteCookie } = ctx;

  /**
   * Manually refresh a session's `lastSeenAt` (the idle-TTL clock).
   *
   * @param {string} sessionId
   * @param {{ now?: number }} [options]
   * @returns {Promise<boolean>}   `false` when the sid isn't in the store.
   */
  async function touch(sessionId, options = {}) {
    assertNonEmptyString(sessionId, 'touch.sessionId');
    const now = options.now ?? Date.now();
    const updated = await store.update(sessionId, { lastSeenAt: now });
    return updated !== null;
  }

  /**
   * Log out the session on `req`. Always returns a delete-cookie so
   * the caller can clear the browser even when no valid token came in.
   *
   * @param {any} req
   * @param {{ reason?: string, now?: number }} [options]
   * @returns {Promise<{ cookie: string, revoked: boolean }>}
   */
  async function revoke(req, options = {}) {
    const now = options.now ?? Date.now();
    const token = extractToken(req);
    if (!token) {
      return { cookie: deleteCookie(), revoked: false };
    }
    /** @type {import('../token.js').SessionTokenPayload} */
    let payload;
    try {
      payload = decodeToken(token, secret, { now });
    } catch {
      return { cookie: deleteCookie(), revoked: false };
    }
    const revoked = await store.revoke(payload.sid, options.reason);
    if (revoked) {
      await fire(events.onRevoke, payload.sid, options.reason);
    }
    if (isObject(req)) {
      req[SESSION_CACHE] = null;
    }
    return { cookie: deleteCookie(), revoked };
  }

  /**
   * Revoke a single session by ID — the "log out that device" button.
   *
   * @param {string} sessionId
   * @param {{ reason?: string }} [options]
   * @returns {Promise<boolean>}
   */
  async function revokeById(sessionId, options = {}) {
    assertNonEmptyString(sessionId, 'revokeById.sessionId');
    const revoked = await store.revoke(sessionId, options.reason);
    if (revoked) {
      await fire(events.onRevoke, sessionId, options.reason);
    }
    return revoked;
  }

  /**
   * Revoke every session for a user — password change, account
   * compromise, offboarding.
   *
   * @param {string} userId
   * @param {{ reason?: string }} [options]
   * @returns {Promise<number>}    Count revoked.
   */
  async function revokeAllForUser(userId, options = {}) {
    assertNonEmptyString(userId, 'revokeAllForUser.userId');
    // Cut-off first: a rotate() in flight that stores its successor after the
    // store has listed the user's sessions sees it and revokes the successor.
    // It also ends the impersonation sessions this user started.
    await recordUserCutoff(store, userId, null, cutoffTtlMs(ctx));
    const count = await store.revokeAllForUser(userId, options.reason);
    if (count > 0) {
      await fire(events.onRevoke, `user:${userId}`, options.reason ?? 'revoke-all-for-user');
    }
    return count;
  }

  /**
   * "Log out everywhere else" — revoke the user's other sessions,
   * keeping the one authenticated on `req`.
   *
   * @param {any} req
   * @param {{ reason?: string, now?: number }} [options]
   * @returns {Promise<number>}    Count revoked.
   */
  async function revokeAllExceptCurrent(req, options = {}) {
    const session = await verify(req, { now: options.now });
    if (!session || !session.userId) {
      return 0;
    }
    await recordUserCutoff(store, session.userId, session.id, cutoffTtlMs(ctx));
    const count = await store.revokeAllExcept(session.userId, session.id, options.reason);
    if (count > 0) {
      await fire(events.onRevoke, `user:${session.userId}:except:${session.id}`, options.reason ?? 'revoke-all-except');
    }
    return count;
  }

  /**
   * All live sessions for a user, newest-seen first — the data behind
   * a "your devices" settings page.
   *
   * @param {string} userId
   * @returns {Promise<import('./types.js').Session[]>}
   */
  async function listActive(userId) {
    assertNonEmptyString(userId, 'listActive.userId');
    const records = await store.listByUser(userId);
    return records.map(projectSession);
  }

  return { touch, revoke, revokeById, revokeAllForUser, revokeAllExceptCurrent, listActive };
}
