import { parseBearer } from '@exortek/shared/http';
import { isString } from '@exortek/shared/predicates';

import { SAFE_METHODS, compileOriginMatcher } from '../internal/patterns.js';

export { getClientIp } from './client-ip.js';
export { webhookVerify, webhookVerifyStripe } from './webhook.js';

/** @type {WeakMap<string[], Set<string>>} */
const safeMethodSets = new WeakMap();

/**
 * @param {string[] | undefined} methods
 * @returns {Set<string>}
 */
function safeMethodSet(methods) {
  if (methods === undefined) {
    return SAFE_METHODS;
  }
  let set = safeMethodSets.get(methods);
  if (!set) {
    set = new Set(methods.map(m => m.toUpperCase()));
    safeMethodSets.set(methods, set);
  }
  return set;
}

/**
 * Parse an `Authorization: Bearer <token>` header. Case-insensitive on the
 * scheme (RFC 7235 §2.1). Returns the token, or `null` when the header is
 * missing / malformed / uses a different scheme.
 *
 * @param {string | undefined | null} headerValue
 * @returns {string | null}
 */
export function bearer(headerValue) {
  return parseBearer(headerValue);
}

/**
 * Defensive Origin / Referer check for state-changing requests. GET / HEAD
 * are usually excluded; POST / PUT / DELETE / PATCH should carry a same-
 * origin `Origin` header (`Referer` as a fallback for older browsers).
 *
 * Complements CORS: CORS controls cross-origin READS, this catches CSRF-
 * like requests where a cookie is present but Origin doesn't match.
 *
 * @param {{
 *   method?: string,
 *   headers?: Record<string, string | undefined>,
 * }} req
 * @param {{
 *   allowedOrigins: Array<string | RegExp>,
 *   safeMethods?: string[],
 * }} options
 * @returns {boolean} true if the request may proceed
 */
export function checkOrigin(req, options) {
  const safe = safeMethodSet(options.safeMethods);
  if (safe.has(String(req.method || '').toUpperCase())) {
    return true;
  }
  const origin = req.headers?.origin ?? req.headers?.referer;
  if (!isString(origin) || origin.length === 0) {
    return false;
  }
  let compared;
  try {
    compared = new URL(origin).origin;
  } catch {
    return false;
  }
  return compileOriginMatcher(options.allowedOrigins, 'checkOrigin.allowedOrigins')(compared);
}
