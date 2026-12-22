/**
 * Composition root: parse the configuration, wire the lifecycle modules in
 * `./manager/`, and hand back one object.
 */

import { createContext } from './manager/config.js';
import { createVerify } from './manager/verify.js';
import { createIssue } from './manager/issue.js';
import { createLifecycle } from './manager/lifecycle.js';
import { createAccess } from './manager/access.js';

/**
 * @typedef {import('./manager/types.js').SessionEvents} SessionEvents
 * @typedef {import('./manager/types.js').SessionManagerConfig} SessionManagerConfig
 * @typedef {import('./manager/types.js').IssueOptions} IssueOptions
 * @typedef {import('./manager/types.js').Session} Session
 * @typedef {import('./manager/types.js').IssueResult} IssueResult
 * @typedef {import('./manager/types.js').SessionTokenPayload} SessionTokenPayload
 * @typedef {import('./manager/types.js').SessionStore} SessionStore
 * @typedef {import('./manager/types.js').SessionRecord} SessionRecord
 * @typedef {import('./manager/types.js').CookieOptions} CookieOptions
 */

/**
 * Create a session manager — the package's main entrypoint. Issues
 * sealed cookie/bearer tokens backed by a server-side store, and
 * exposes the verify / rotate / revoke lifecycle around them.
 *
 * The returned object's type is inferred — consumers get the full
 * method surface in the generated `.d.ts` without a hand-maintained
 * typedef drifting out of sync.
 *
 * @param {SessionManagerConfig} config
 */
export function createSessionManager(config) {
  const ctx = createContext(config);
  const { verify, markFresh, requireFreshAuth, extractToken } = createVerify(ctx);
  const { issue, impersonate } = createIssue(ctx, { verify });
  const { rotate, upgrade } = createLifecycle(ctx, { verify, issue });
  const { touch, revoke, revokeById, revokeAllForUser, revokeAllExceptCurrent, listActive } = createAccess(ctx, {
    verify,
    extractToken,
  });

  return {
    issue,
    verify,
    touch,
    rotate,
    markFresh,
    requireFreshAuth,
    impersonate,
    revoke,
    deleteCookie: ctx.deleteCookie,
    revokeById,
    revokeAllForUser,
    revokeAllExceptCurrent,
    listActive,
    upgrade,
    get cookieName() {
      return ctx.cookieName;
    },
    get store() {
      return ctx.userStore;
    },
    extractToken,
  };
}
