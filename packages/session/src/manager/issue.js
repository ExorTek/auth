/** Session creation: a fresh login, and an admin borrowing an identity. */

import { SessionError, ErrorCode } from '../errors.js';
import { assertNonEmptyString, invalidArgument } from '../internal/guards.js';
import { fire } from '../internal/events.js';
import { parseDuration } from '../internal/duration.js';
import { generateSessionId } from '../token.js';
import { readIp, readUserAgent } from '../fingerprint.js';
import { mintSession } from './mint.js';
import { normalizeClaims } from '../internal/claims.js';

const REMEMBER_ME_TTL_FACTOR = 2;

/**
 * @param {import('./types.js').ManagerContext} ctx
 * @param {{ verify: ReturnType<typeof import('./verify.js').createVerify>['verify'] }} deps
 */
export function createIssue(ctx, { verify }) {
  const {
    store,
    events,
    ttlMs,
    mutex,
    bindTo,
    anonymousAllowed,
    concurrentLimit,
    labelDevice,
    impersonationEnabled,
    impersonationAuthorize,
    impersonationTtlMs,
  } = ctx;

  /**
   * Mint a new session: writes the server-side record and returns the
   * sealed token plus a ready-to-send Set-Cookie value.
   *
   * @param {import('./types.js').IssueOptions} [options]
   * @returns {Promise<import('./types.js').IssueResult>}
   */
  async function issue(options = {}) {
    const now = options.now ?? Date.now();
    const userId = options.userId ?? null;
    if (userId === null && !anonymousAllowed) {
      throw invalidArgument(
        'issue: anonymous sessions are disabled — pass `anonymous: true` to createSessionManager or supply a userId',
      );
    }
    if (userId !== null && typeof userId !== 'string') {
      throw invalidArgument(`issue: userId must be a string or null; got ${typeof userId}`);
    }
    // When the concurrent limit is enabled, the entire count →
    // evict-oldest → put sequence must run under a per-user mutex.
    // Wrapping only the check would still leave a race where two
    // parallel issues both see `active < limit` and both put — leaving
    // us at limit+1.
    if (concurrentLimit !== undefined && userId !== null) {
      return mutex.withLock(`limit:${userId}`, () => issueLocked(options, now, userId));
    }
    return issueLocked(options, now, userId);
  }

  /**
   * @param {import('./types.js').IssueOptions} options
   * @param {number} now
   * @param {string | null} userId
   * @returns {Promise<import('./types.js').IssueResult>}
   */
  async function issueLocked(options, now, userId) {
    if (concurrentLimit !== undefined && userId !== null) {
      // Evict until we're strictly below the limit — the store may
      // already be OVER it (limit lowered between deploys, or a
      // multi-worker race slipped extras in), and a single eviction
      // would leave it there forever.
      const active = await store.countActive(userId, { limit: concurrentLimit });
      if (active >= concurrentLimit) {
        // One read of the list (newest-seen first) covers every eviction.
        const list = await store.listByUser(userId);
        for (let i = list.length - 1; i >= 0 && i >= concurrentLimit - 1; i--) {
          await store.revoke(list[i].sid, 'concurrent-limit');
          await fire(events.onRevoke, list[i].sid, 'concurrent-limit');
        }
      }
    }
    const durationMs = options.rememberMe ? ttlMs * REMEMBER_ME_TTL_FACTOR : ttlMs;
    const expiresAt = now + durationMs;
    const claims =
      options.claims === undefined || options.claims === null
        ? {}
        : normalizeClaims(options.claims, 'issue.options.claims', ctx.maxClaimsBytes);

    const req = options.req;
    if (bindTo && !req) {
      throw invalidArgument(
        'issue: bindTo is configured but no `req` was passed — the resulting session would ship no fingerprint and silently skip binding checks at verify. Pass options.req.',
      );
    }
    const ip = req ? readIp(req) : undefined;
    const ua = req ? readUserAgent(req) : undefined;

    /** @type {import('./types.js').SessionRecord} */
    const record = {
      sid: generateSessionId(),
      uid: userId,
      claims,
      issuedAt: now,
      authAt: now,
      expiresAt,
      lastSeenAt: now,
      isAnonymous: userId === null,
      revoked: false,
    };
    // Remembered so rotate() can keep the cookie persistent: only a
    // "remember me" session outlives the browser.
    if (options.rememberMe) {
      record.rememberMe = true;
    }
    // Always sample ip/ua when a request is available — bindTo controls
    // whether they *invalidate* on mismatch (via fingerprint), but
    // suspicious-activity detection and the settings UI want the raw
    // values regardless.
    if (ip) {
      record.ip = ip;
    }
    if (ua) {
      record.ua = ua;
    }
    if (options.deviceLabel) {
      record.deviceLabel = String(options.deviceLabel);
    } else if (labelDevice && ua) {
      const label = labelFor(ua);
      if (label) {
        record.deviceLabel = label;
      }
    }
    await store.put(record);

    const result = mintSession(ctx, record, { req, now, persistent: Boolean(options.rememberMe) });
    await fire(events.onIssue, result.session);
    return result;
  }

  /**
   * Mint a short-lived session for `targetUserId` on behalf of the
   * admin authenticated on `adminReq`. Requires `impersonation: true`
   * in the manager config; chaining (impersonating from an already-
   * impersonated session) is refused to keep the audit trail honest.
   *
   * @param {any} adminReq
   * @param {string} targetUserId
   * @param {{ ttl?: string | number, claims?: object, reason?: string, now?: number }} [options]
   * @returns {Promise<import('./types.js').IssueResult>}
   */
  async function impersonate(adminReq, targetUserId, options = {}) {
    if (!impersonationEnabled) {
      throw invalidArgument(
        'impersonate: impersonation is disabled — pass `impersonation: true` to createSessionManager',
      );
    }
    assertNonEmptyString(targetUserId, 'impersonate.targetUserId');
    const adminSession = await verify(adminReq);
    if (!adminSession || !adminSession.userId) {
      throw new SessionError(ErrorCode.INVALID_TOKEN, 'impersonate: admin session is not valid');
    }
    // No chaining: an impersonation session may not start another one.
    // The second hop would record the *borrowed* identity as
    // `impersonatedBy`, erasing the real admin from the audit trail.
    if (adminSession.impersonatedBy !== undefined) {
      throw invalidArgument(
        'impersonate: the current session is itself an impersonation — chaining is not allowed; act from the real admin session',
      );
    }
    // Any valid session reached this point; whether it may borrow this
    // user's identity is the application's call.
    const allowed = await /** @type {NonNullable<typeof impersonationAuthorize>} */ (impersonationAuthorize)({
      admin: adminSession,
      targetUserId,
      reason: options.reason,
      req: adminReq,
    });
    if (allowed !== true) {
      throw new SessionError(ErrorCode.FORBIDDEN, 'impersonate: not authorized to impersonate this user');
    }
    const now = options.now ?? Date.now();
    // Impersonation runs against its own (shorter) TTL — the regular
    // ttlMs would keep an admin's borrowed identity alive for the full
    // session window (7 days by default). A per-call `options.ttl` may
    // shorten it, never extend it.
    const durationMs = options.ttl !== undefined ? parseDuration(options.ttl, 'impersonate.ttl') : impersonationTtlMs;
    if (!(durationMs > 0) || durationMs > impersonationTtlMs) {
      throw invalidArgument(
        `impersonate.ttl must be positive and at most impersonationTtl (${impersonationTtlMs} ms); got ${durationMs}`,
      );
    }
    const expiresAt = now + durationMs;
    /** @type {import('./types.js').SessionRecord} */
    const record = {
      sid: generateSessionId(),
      uid: targetUserId,
      claims:
        options.claims === undefined || options.claims === null
          ? {}
          : normalizeClaims(options.claims, 'impersonate.options.claims', ctx.maxClaimsBytes),
      issuedAt: now,
      authAt: now,
      expiresAt,
      lastSeenAt: now,
      isAnonymous: false,
      revoked: false,
      impersonatedBy: adminSession.userId,
    };
    if (options.reason) {
      // Store the audit-trail reason as its own field, not smuggled
      // through the claims object.
      record.impersonationReason = String(options.reason);
    }
    await store.put(record);
    const result = mintSession(ctx, record, { req: adminReq, now, imp: adminSession.userId });
    await fire(events.onIssue, result.session);
    return result;
  }

  // A label is cosmetic, so a failing labeller never fails a login.
  /** @param {string} ua */
  function labelFor(ua) {
    try {
      const label = /** @type {NonNullable<typeof labelDevice>} */ (labelDevice)(ua);
      return typeof label === 'string' ? label : undefined;
    } catch {
      return undefined;
    }
  }

  return { issue, impersonate };
}
