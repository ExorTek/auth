import { isArray, isString } from '@exortek/shared/predicates';

export { safeRedirect, createSafeRedirect } from './safe-redirect.js';

/** @typedef {import('./safe-redirect.js').SafeRedirectOptions} SafeRedirectOptions */
/** @typedef {import('./safe-redirect.js').SafeRedirectResult} SafeRedirectResult */
/** @typedef {import('./safe-redirect.js').SafeRedirector} SafeRedirector */

/**
 * @typedef {object} ExtractReturnUrlOptions
 * @property {string[]} [queryParams=['next','return_to','returnTo','redirect']]
 *   Query param names to check, in priority order.
 *   `redirect_uri` is deliberately not a default: it is an OAuth protocol
 *   parameter, not a post-login return URL. Add it explicitly if you want it.
 * @property {string | string[]} [headerName]
 *   Header name(s) to fall back to (e.g. `'x-return-to'`). Case-insensitive.
 * @property {string} [cookieName]
 *   Cookie name to check as a last resort. Requires cookies to be
 *   pre-parsed onto `req.cookies` (adapter middleware does this).
 */

/**
 * Pick the user-supplied "come back to" URL from wherever the client
 * stashed it — query string, header, or cookie. Returns the first
 * non-empty candidate. Does NOT validate — pipe the result into
 * `safeRedirect` before actually redirecting:
 *
 *   const raw = extractReturnUrl(req, {
 *     queryParams: ['next', 'return_to'],
 *     headerName: 'x-return-to',
 *   })
 *   const { safe, url } = safeRedirect(raw, { allowedHosts: [...] })
 *   res.redirect(url)
 *
 * @param {{
 *   query?: Record<string, unknown>,
 *   headers?: Record<string, string | string[] | undefined>,
 *   cookies?: Record<string, string | undefined>,
 * }} req
 * @param {ExtractReturnUrlOptions} [options]
 * @returns {string | undefined}
 */
export function extractReturnUrl(req, options = {}) {
  const queryParams = options.queryParams ?? ['next', 'return_to', 'returnTo', 'redirect'];
  const q = req.query ?? {};
  for (const name of queryParams) {
    const value = q[name];
    // Take the first entry when frameworks parse query params as arrays.
    const scalar = isArray(value) ? value[0] : value;
    if (isString(scalar) && scalar.length > 0) {
      return scalar;
    }
  }

  if (options.headerName) {
    const headerNames = isArray(options.headerName) ? options.headerName : [options.headerName];
    for (const name of headerNames) {
      const raw = req.headers?.[name.toLowerCase()];
      const scalar = isArray(raw) ? raw[0] : raw;
      if (isString(scalar) && scalar.length > 0) {
        return scalar;
      }
    }
  }

  if (options.cookieName && req.cookies) {
    const c = req.cookies[options.cookieName];
    if (isString(c) && c.length > 0) {
      return c;
    }
  }

  return undefined;
}

/**
 * Compare two URLs by origin (scheme + host + port). Uses WHATWG URL
 * parsing so `https://example.com` and `https://example.com:443/foo`
 * compare equal. Returns `false` on any parse failure — never throws.
 *
 * Complements `checkOrigin`, which reads `Origin` / `Referer` headers off
 * a request. `isSameOrigin` is the primitive both callers land on when
 * they need direct URL-to-URL comparison (OAuth callback validation,
 * Referer-based flow checks, allowlist-of-one matching).
 *
 * @param {string | URL | undefined | null} a
 * @param {string | URL | undefined | null} b
 * @returns {boolean}
 */
export function isSameOrigin(a, b) {
  if (a == null || b == null) {
    return false;
  }
  try {
    const oa = a instanceof URL ? a.origin : new URL(a).origin;
    const ob = b instanceof URL ? b.origin : new URL(b).origin;
    // Opaque origins (`data:`, `javascript:`, `file:`, custom schemes)
    // serialize as the string 'null' — equal as strings, never the same
    // origin (WHATWG HTML §7.5).
    if (oa === 'null' || ob === 'null') {
      return false;
    }
    return oa === ob;
  } catch {
    return false;
  }
}
