/** Request authentication and the fresh-auth ("sudo mode") checks built on it. */

import { isFunction, isObject } from '@exortek/shared/predicates';

import { SessionError, ErrorCode } from '../errors.js';
import { invalidArgument } from '../internal/guards.js';
import { fire } from '../internal/events.js';
import { readCookie, SESSION_CACHE } from '../internal/request.js';
import { decodeToken } from '../token.js';
import { computeFingerprint } from '../fingerprint.js';
import { detectSuspicious } from './suspicious.js';
import { projectSession } from './project.js';
import { loginTime } from '../internal/cutoff.js';

/** @param {import('./types.js').ManagerContext} ctx */
export function createVerify(ctx) {
  const { store, events, secret, idleTtlMs, touchEveryMs, bindTo, bindStrictness, suspiciousActivity } = ctx;

  /**
   * @param {any} req
   * @param {string} reason
   */
  async function deny(req, reason) {
    req[SESSION_CACHE] = null;
    await fire(events.onDeny, reason, req);
    return null;
  }

  /**
   * @param {any} req
   * @param {string} sid
   * @param {string} reason
   */
  async function revokeAndDeny(req, sid, reason) {
    await store.revoke(sid, reason);
    await deny(req, reason);
    await fire(events.onRevoke, sid, reason);
    return null;
  }

  // Fingerprint binding — fail closed: tokens missing `fp` are rejected when
  // `bindTo` is configured, so no code path can silently skip binding. Returns
  // the failure, or `null` when the request matches the token.
  /**
   * @param {any} req
   * @param {import('../token.js').SessionTokenPayload} payload
   */
  function checkBinding(req, payload) {
    if (!payload.fp) {
      return { reason: 'fingerprint-missing', previous: { fp: null }, current: { fp: null } };
    }
    const current = computeFingerprint(req, /** @type {NonNullable<typeof bindTo>} */ (bindTo));
    if (current === payload.fp) {
      return null;
    }
    return { reason: 'fingerprint-mismatch', previous: { fp: payload.fp }, current: { fp: current ?? null } };
  }

  /** @param {any} req */
  function extractToken(req) {
    return readCookie(req, ctx.cookieName);
  }

  /**
   * Authenticate a request. Returns the live `Session` or `null` —
   * never throws for bad/expired/missing tokens (those surface through
   * the `onDeny` event instead). The result is cached on the request
   * object, so repeated calls within one request hit the store once.
   *
   * @param {any} req                     Framework request (needs `.headers`).
   * @param {{ now?: number }} [options]
   * @returns {Promise<import('./types.js').Session | null>}
   */
  async function verify(req, options = {}) {
    if (!req) {
      return null;
    }
    if (req[SESSION_CACHE] !== undefined) {
      return req[SESSION_CACHE];
    }
    const now = options.now ?? Date.now();
    const token = extractToken(req);
    if (!token) {
      req[SESSION_CACHE] = null;
      return null;
    }
    /** @type {import('../token.js').SessionTokenPayload} */
    let payload;
    try {
      payload = decodeToken(token, secret, { now });
    } catch (err) {
      // All onDeny reasons are lowercase kebab — normalize the crypto/
      // session error codes (SCREAMING_SNAKE) into that shape so
      // consumers see a single vocabulary.
      return deny(req, /** @type {{ code?: string }} */ (err)?.code === 'EXPIRED' ? 'expired' : 'invalid-token');
    }
    const record = await store.get(payload.sid);
    if (!record) {
      return deny(req, 'session-not-found');
    }
    if (record.revoked) {
      return deny(req, 'revoked');
    }
    if (record.expiresAt <= now) {
      return deny(req, 'expired');
    }
    if (now - record.lastSeenAt > idleTtlMs) {
      return revokeAndDeny(req, payload.sid, 'idle-timeout');
    }
    // An impersonation session acts on the admin's authority: it ends when
    // the admin's sessions are revoked (revokeAllForUser / revokeAllExcept-
    // Current), whose cut-off covers every session started before it.
    if (record.impersonatedBy !== undefined && isFunction(store.getUserCutoff)) {
      const cutoff = await store.getUserCutoff(record.impersonatedBy);
      if (cutoff && loginTime(record) <= cutoff.at) {
        return revokeAndDeny(req, payload.sid, 'impersonator-revoked');
      }
    }
    const failure = bindTo ? checkBinding(req, payload) : null;
    if (failure) {
      if (bindStrictness !== 'soft') {
        return revokeAndDeny(req, payload.sid, failure.reason);
      }
      if (suspiciousActivity) {
        await fire(suspiciousActivity.onDetected, { userId: record.uid, sessionId: record.sid, ...failure });
      }
    }
    // Suspicious-activity: soft signal, doesn't revoke — flags for the app.
    if (suspiciousActivity && record.uid) {
      await detectSuspicious(ctx, req, record);
    }
    // Rolling touch — sampled at touchEvery to bound store write traffic.
    if (now - record.lastSeenAt > touchEveryMs) {
      await store.update(payload.sid, { lastSeenAt: now }, record);
      record.lastSeenAt = now;
    }
    const session = projectSession(record);
    req[SESSION_CACHE] = session;
    await fire(events.onVerify, session);
    return session;
  }

  /**
   * Record a fresh re-authentication ("sudo mode") on the current
   * session — pair with {@link requireFreshAuth} on sensitive routes.
   *
   * @param {any} req
   * @param {{ now?: number }} [options]
   * @returns {Promise<{ freshAt: number }>}
   */
  async function markFresh(req, options = {}) {
    const now = options.now ?? Date.now();
    const session = await verify(req, { now });
    if (!session) {
      throw new SessionError(ErrorCode.INVALID_TOKEN, 'markFresh: no valid session');
    }
    // A fresh-auth stamp says the account holder just proved who they are;
    // inside an impersonation session nobody did.
    if (session.impersonatedBy !== undefined) {
      throw new SessionError(ErrorCode.FORBIDDEN, 'markFresh: not allowed in an impersonation session');
    }
    await store.update(session.id, { freshAt: now });
    if (isObject(req)) {
      // Bust the per-request cache so the caller sees the updated freshAt.
      delete req.__exortekSession;
    }
    return { freshAt: now };
  }

  /**
   * Check that the session re-authenticated within the last
   * `maxAgeSeconds`. Returns `false` for missing sessions, sessions
   * that never called {@link markFresh}, and stale fresh-auth stamps.
   *
   * @param {any} req
   * @param {{ maxAgeSeconds: number, now?: number }} options
   * @returns {Promise<boolean>}
   */
  async function requireFreshAuth(req, options = /** @type {{ maxAgeSeconds: number, now?: number }} */ ({})) {
    const maxAgeSeconds = options.maxAgeSeconds;
    if (typeof maxAgeSeconds !== 'number' || !Number.isFinite(maxAgeSeconds) || maxAgeSeconds <= 0) {
      throw invalidArgument('requireFreshAuth.options.maxAgeSeconds must be a positive number');
    }
    const now = options.now ?? Date.now();
    const session = await verify(req, { now });
    if (!session) {
      return false;
    }
    if (typeof session.freshAt !== 'number') {
      return false;
    }
    return now - session.freshAt <= maxAgeSeconds * 1000;
  }

  return { verify, markFresh, requireFreshAuth, extractToken };
}
