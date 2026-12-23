/** Replacing the session on a request: rotation and anonymous → signed-in upgrade. */

import { isFunction, isObject } from '@exortek/shared/predicates';

import { SessionError, ErrorCode } from '../errors.js';
import { assertNonEmptyString, invalidArgument } from '../internal/guards.js';
import { fire } from '../internal/events.js';
import { SESSION_CACHE } from '../internal/request.js';
import { generateSessionId } from '../token.js';
import { detectSuspicious } from './suspicious.js';
import { copyOptionalFields } from './project.js';
import { mintSession } from './mint.js';
import { cutoffTtlMs, loginTime } from '../internal/cutoff.js';
import { normalizeClaims } from '../internal/claims.js';

/**
 * @param {import('./types.js').ManagerContext} ctx
 * @param {{
 *   verify: ReturnType<typeof import('./verify.js').createVerify>['verify'],
 *   issue: ReturnType<typeof import('./issue.js').createIssue>['issue'],
 * }} deps
 */
export function createLifecycle(ctx, { verify, issue }) {
  const { store, events, mutex, suspiciousActivity } = ctx;

  /**
   * Rotate the current request's session — mint a new token, revoke the
   * old server-side record. Standard practice after privilege
   * escalation, sensitive-action completion, or on a schedule.
   *
   * @param {any} req
   * @param {{ claims?: object, now?: number }} [options]
   * @returns {Promise<import('./types.js').IssueResult & { previousId: string }>}
   */
  async function rotate(req, options = {}) {
    const now = options.now ?? Date.now();
    const current = await verify(req, { now });
    if (!current) {
      throw new SessionError(ErrorCode.INVALID_TOKEN, 'rotate: no valid session to rotate');
    }
    return mutex.withLock(`rotate:${current.id}`, () => rotateLocked(req, current, options, now));
  }

  /**
   * @param {any} req
   * @param {import('./types.js').Session} current
   * @param {{ claims?: object }} options
   * @param {number} now
   */
  async function rotateLocked(req, current, options, now) {
    // Re-fetch under the lock — a parallel rotate may have already
    // consumed the session between our verify above and the lock
    // grant. When it did, the store has the session marked revoked
    // and we short-circuit rather than mint a duplicate.
    const oldRecord = await store.get(current.id);
    if (!oldRecord || oldRecord.revoked) {
      throw new SessionError(
        ErrorCode.SESSION_NOT_FOUND,
        'rotate: session was rotated or revoked by a concurrent request',
      );
    }
    // Fire suspicious-activity for context drift during rotate too — a
    // privilege-escalation flow initiated from a new IP is exactly the
    // shape of activity that deserves an alert.
    if (suspiciousActivity && oldRecord.uid) {
      await detectSuspicious(ctx, req, oldRecord);
    }
    // Kill the old record atomically before issuing the new one — a
    // concurrent verify against the old token now returns null.
    // When the store offers an atomic claim (Redis does), use it: the
    // in-process mutex above cannot stop a second worker from rotating the
    // same token, and only the claim winner may mint a successor.
    if (isFunction(store.consume)) {
      if (!(await store.consume(current.id, 'rotated'))) {
        throw new SessionError(
          ErrorCode.SESSION_NOT_FOUND,
          'rotate: session was rotated or revoked by a concurrent request',
        );
      }
    } else {
      await store.revoke(current.id, 'rotated');
    }
    await fire(events.onRevoke, current.id, 'rotated');

    // Preserve absolute expiry so the total session lifetime doesn't
    // extend — rotation should not become a way to keep an old session
    // alive forever.
    const expiresAt = oldRecord.expiresAt;
    const claims =
      options.claims === undefined || options.claims === null
        ? oldRecord.claims
        : normalizeClaims(options.claims, 'rotate.options.claims', ctx.maxClaimsBytes);

    /** @type {import('./types.js').SessionRecord} */
    const next = {
      sid: generateSessionId(),
      uid: oldRecord.uid,
      claims,
      issuedAt: now,
      authAt: loginTime(oldRecord),
      expiresAt,
      lastSeenAt: now,
      isAnonymous: oldRecord.isAnonymous,
      revoked: false,
    };
    if (oldRecord.rememberMe) {
      next.rememberMe = true;
    }
    copyOptionalFields(oldRecord, next);
    await store.put(next);
    await enforceUserCutoff(current.id, next);

    const { token, cookie, session } = mintSession(ctx, next, { req, now, persistent: Boolean(next.rememberMe) });
    // Invalidate the per-request cache so a subsequent `verify(req)`
    // sees the new session rather than the pre-rotate one.
    if (isObject(req)) {
      delete req[SESSION_CACHE];
    }
    await fire(events.onRotate, current.id, session);
    return { token, cookie, session, previousId: current.id };
  }

  /**
   * A revokeAllForUser() that listed the user's sessions after the old
   * record was spent and before `next` was stored missed `next`. Its cut-off
   * (written before the list) is visible now: revoke `next` unless it
   * continues the session the revocation kept.
   *
   * @param {string} previousId
   * @param {import('./types.js').SessionRecord} next
   */
  async function enforceUserCutoff(previousId, next) {
    if (!next.uid || !isFunction(store.getUserCutoff)) {
      return;
    }
    const cutoff = await store.getUserCutoff(next.uid);
    if (!cutoff || loginTime(next) > cutoff.at) {
      return;
    }
    if (cutoff.keep === previousId && isFunction(store.setUserCutoff)) {
      // The kept session moves to its successor.
      await store.setUserCutoff(next.uid, { ...cutoff, keep: next.sid }, cutoffTtlMs(ctx));
      return;
    }
    await store.revoke(next.sid, 'revoked');
    throw new SessionError(ErrorCode.SESSION_NOT_FOUND, "rotate: the user's sessions were revoked meanwhile");
  }

  /**
   * Attach a userId to the currently-anonymous session on `req`.
   *
   *   const cart = anon.session.claims.cart
   *   await sessions.upgrade(req, userId, { mergeClaims: { cart } })
   *
   * The old anonymous record is revoked, a fresh session is issued
   * with the merged claims, and a new cookie is returned. Typical use
   * case is a guest checkout where the shopping cart lives on the
   * anonymous session and should survive the login.
   *
   * @param {any} req
   * @param {string} userId
   * @param {{ mergeClaims?: object, now?: number }} [options]
   * @returns {Promise<import('./types.js').IssueResult>}
   */
  async function upgrade(req, userId, options = {}) {
    assertNonEmptyString(userId, 'upgrade.userId');
    const anon = await verify(req, { now: options.now });
    if (!anon) {
      throw new SessionError(ErrorCode.INVALID_TOKEN, 'upgrade: no valid session on the request');
    }
    if (!anon.isAnonymous) {
      throw invalidArgument('upgrade: session is already authenticated — call rotate() or issue() instead');
    }
    const merged = isObject(options.mergeClaims) ? { ...anon.claims, ...options.mergeClaims } : anon.claims;
    // Mint the authenticated session FIRST, revoke the anonymous record
    // only once that succeeded — the reverse order would leave the user
    // with no session at all (and a lost cart) if issue() throws on a
    // store hiccup.
    const result = await issue({ userId, claims: merged, req, now: options.now });
    await store.revoke(anon.id, 'upgraded');
    await fire(events.onRevoke, anon.id, 'upgraded');
    if (isObject(req)) {
      // Bust the per-request cache — it still holds the anonymous session.
      req[SESSION_CACHE] = result.session;
    }
    return result;
  }

  return { rotate, upgrade };
}
