import { isFunction, isObject, isString } from '@exortek/shared/predicates';

import {
  generate as csrfGenerate,
  generateForSession as csrfGenerateForSession,
  verify as csrfVerify,
  verifyForSession as csrfVerifyForSession,
} from '../csrf/index.js';
import { invalidArgument } from '../internal/guards.js';

/** @typedef {ReturnType<typeof import('./options.js').normalizeCsrf>} CsrfConfig */

/**
 * @param {CsrfConfig} csrfConfig
 */
function issueCsrfToken(csrfConfig) {
  return csrfGenerate(csrfConfig.secret);
}

/**
 * @param {CsrfConfig} csrfConfig
 * @param {string} cookie
 * @param {string} headerValue
 */
function verifyCsrfPair(csrfConfig, cookie, headerValue) {
  return csrfVerify(cookie, headerValue, csrfConfig.secret);
}

/**
 * A response that carries a CSRF token must not be cached: a shared cache
 * would hand one visitor's token to the next. Set at send time, so a
 * handler or static middleware that sets its own policy afterwards does not
 * undo it.
 *
 * @param {import('./runners.js').AdapterContext} ctx
 */
function keepUncached(ctx) {
  ctx.setHeaderAtSend('Cache-Control', 'private, no-store');
}

/**
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {Promise<string | undefined>}
 */
async function _rawExtractCsrf(csrf, ctx) {
  if (isFunction(csrf.tokenFromRequest)) {
    return csrf.tokenFromRequest(ctx.rawReq());
  }
  const h = ctx.getHeader(csrf.headerName);
  if (isString(h) && h.length > 0) {
    return h;
  }
  // Express/Fastify both hand back an already-parsed body; await
  // uniformly in case a custom AdapterContext resolves it lazily.
  const body = await ctx.body();
  if (isObject(body)) {
    const v = /** @type {Record<string, unknown>} */ (body)[csrf.formField];
    if (isString(v) && v.length > 0) {
      return v;
    }
  }
  return undefined;
}

/**
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {unknown}  `undefined` when the token still has to decide.
 */
function checkFetchMetadata(csrf, ctx) {
  if (!csrf.fetchMetadata) {
    return undefined;
  }
  // Browser-controlled: page script cannot set or forge it.
  const site = ctx.getHeader('sec-fetch-site');
  if (site === 'same-origin' || site === 'none') {
    return null;
  }
  if (site === 'cross-site') {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return undefined;
}

/**
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {string | undefined}
 */
function sessionIdOf(csrf, ctx) {
  // Only called on the session-mode path, where `getSessionId` is set.
  const id = /** @type {NonNullable<CsrfConfig['getSessionId']>} */ (csrf.getSessionId)(ctx.rawReq());
  return checkSessionId(id);
}

/**
 * The session id for verifying an unsafe request. A lookup that throws
 * (`req => req.session.id` for a visitor without a session) means there is
 * no session to bind to, so the request is refused, not failed with a 500.
 *
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {string | undefined}
 */
function sessionIdForVerify(csrf, ctx) {
  let id;
  try {
    id = /** @type {NonNullable<CsrfConfig['getSessionId']>} */ (csrf.getSessionId)(ctx.rawReq());
  } catch {
    return undefined;
  }
  return checkSessionId(id);
}

/**
 * @param {unknown} id
 * @returns {string | undefined}
 */
function checkSessionId(id) {
  if (id && isFunction(/** @type {any} */ (id).then)) {
    throw invalidArgument('csrf.getSessionId must be synchronous');
  }
  return isString(id) && id.length > 0 ? id : undefined;
}

/**
 * Session-bound tokens: nothing is stored, so there is no cookie to issue.
 *
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
async function runSessionCsrf(csrf, ctx) {
  ctx.decorate('csrfToken', () => {
    // Looked up per call: the handler may have just created or rotated the session.
    const id = sessionIdOf(csrf, ctx);
    if (id === undefined) {
      return undefined;
    }
    keepUncached(ctx);
    return csrfGenerateForSession(id, csrf.secret);
  });

  if (csrf.ignoreMethods.has(ctx.method().toUpperCase())) {
    return null;
  }
  const decided = checkFetchMetadata(csrf, ctx);
  if (decided !== undefined) {
    return decided;
  }
  const id = sessionIdForVerify(csrf, ctx);
  const submitted = await _rawExtractCsrf(csrf, ctx);
  if (id === undefined || !submitted || !csrfVerifyForSession(submitted, id, csrf.secret)) {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return null;
}

/**
 * @param {CsrfConfig} csrf
 * @param {import('./runners.js').AdapterContext} ctx
 * @returns {Promise<unknown>}
 */
export async function runCsrf(csrf, ctx) {
  if (csrf.getSessionId) {
    return runSessionCsrf(csrf, ctx);
  }
  const cookies = ctx.cookies();
  const cookieToken = cookies[csrf.cookieName];

  /** @type {string | null} */
  let pending = null;
  const issue = () => {
    pending = issueCsrfToken(csrf);
    ctx.setCookie(csrf.cookieName, pending, csrf.cookieOptions);
    keepUncached(ctx);
    return pending;
  };
  ctx.decorate('csrfToken', () => {
    if (pending) {
      return pending;
    }
    // A cookie the caller already holds and whose HMAC checks out is reused,
    // so a second page render does not invalidate forms open in other tabs.
    if (cookieToken && verifyCsrfPair(csrf, cookieToken, cookieToken)) {
      keepUncached(ctx);
      return cookieToken;
    }
    return issue();
  });

  if (csrf.ignoreMethods.has(ctx.method().toUpperCase())) {
    // Issued when a page asks for it: a response that never renders a token
    // (a landing page, a crawler hit, a health check) sets no cookie and
    // stays cacheable. `eager` issues one on every safe request without it.
    if (csrf.eager && !cookieToken) {
      issue();
    }
    return null;
  }

  const decided = checkFetchMetadata(csrf, ctx);
  if (decided !== undefined) {
    return decided;
  }

  const submitted = await _rawExtractCsrf(csrf, ctx);
  if (!cookieToken || !submitted || !verifyCsrfPair(csrf, cookieToken, submitted)) {
    return ctx.json(403, { error: 'CsrfInvalid' });
  }
  return null;
}
