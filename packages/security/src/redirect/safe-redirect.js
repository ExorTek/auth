import { isArray, isObject } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';
import { checkHostPattern, hostMatches, isValidHostname } from '../internal/hosts.js';

/**
 * @typedef {object} SafeRedirectOptions
 * @property {string} [defaultTo='/']
 *   Where to send the user when the input fails validation. Must itself be
 *   a safe target — validated on option parse.
 * @property {Array<string> | string} [allowedHosts]
 *   Hostnames (case-insensitive) that are trusted external targets. Use a
 *   leading `*.` for subdomain wildcards: `*.example.com` matches
 *   `app.example.com` and `sub.app.example.com` but NOT `example.com`
 *   itself. Absolute URLs whose hostname doesn't match any entry are
 *   rejected. Omit to disallow all absolute URLs. Entries are host names
 *   only: a scheme, port or path, a leading dot, a bare `*` or a wildcard
 *   over a top-level domain (`*.com`) throws. Ports are not compared.
 * @property {Array<string>} [allowedSchemes=['https']]
 *   Schemes permitted on absolute URLs. `http` is off by default so an
 *   allowlisted host cannot be reached over cleartext; pass
 *   `['http', 'https']` to accept both. `javascript:` / `data:` / `vbscript:`
 *   are ALWAYS rejected regardless of this option — a bug in your allowlist
 *   shouldn't turn into XSS.
 * @property {boolean} [allowRelative=true]
 *   Whether same-origin paths (`/foo`, `/foo?bar`) are accepted. Turn off
 *   for flows where you want an explicit allowlist even for internal URLs.
 */

/**
 * @typedef {object} SafeRedirectResult
 * @property {boolean} safe    True if the input was accepted; false when
 *                             the returned `url` is the fallback.
 * @property {string}  url     The URL you should redirect to.
 * @property {string}  [reason] When unsafe, a short code explaining why
 *                             (`'empty' | 'illegal-chars' | 'protocol-relative'
 *                              | 'malformed' | 'scheme' | 'userinfo' | 'host'
 *                              | 'relative-not-allowed'`). Useful for logging.
 */

/**
 * A guard with its options already validated. Keys of `overrides` replace the
 * factory's value for that call only; a key left `undefined` or `null` keeps
 * it. Invalid overrides throw, like invalid factory options.
 *
 * @typedef {(target: unknown, overrides?: SafeRedirectOptions) => SafeRedirectResult} SafeRedirector
 */

/**
 * @typedef {object} RedirectPolicy
 * @property {string} defaultTo
 * @property {Set<string>} allowedSchemes
 * @property {string[] | null} allowedHosts
 * @property {boolean} allowRelative
 */

// Schemes that are UNCONDITIONALLY dangerous. Even if a caller misconfigures
// their allowlist to include one of these, `safeRedirect` still refuses —
// silently swapping an XSS vector into the fallback URL is safer than
// respecting the option verbatim.
const HARD_BAN_SCHEMES = new Set(['javascript', 'data', 'vbscript', 'file', 'blob']);

// Whitespace, control characters and backslashes. Browsers strip or rewrite
// them, so a path that carries one is not the path it looks like.
const ILLEGAL_CHARS = /[\x00-\x1f\s\\]/;

/** @type {Readonly<RedirectPolicy>} */
const DEFAULT_POLICY = Object.freeze({
  defaultTo: '/',
  allowedSchemes: new Set(['https']),
  allowedHosts: null,
  allowRelative: true,
});

/**
 * @param {unknown} hosts
 * @returns {string[] | null}  Lower-cased patterns.
 */
function normalizeHosts(hosts) {
  if (hosts === undefined || hosts === null) {
    return null;
  }
  const list = isArray(hosts) ? hosts : [hosts];
  return list.map(h => checkHostPattern(h, 'safeRedirect: allowedHosts', invalidArgument));
}

/**
 * @param {unknown} schemes
 * @returns {Set<string> | null}
 */
function normalizeSchemes(schemes) {
  if (schemes === undefined || schemes === null) {
    return null;
  }
  if (!isArray(schemes) || !schemes.every(s => typeof s === 'string' && /^[a-z][a-z0-9+.-]*$/i.test(s))) {
    throw invalidArgument(
      `safeRedirect: allowedSchemes must be an array of scheme names, such as ['https']; got ${JSON.stringify(schemes)}`,
    );
  }
  return new Set(schemes.map(s => s.toLowerCase()));
}

/**
 * @param {string} input
 */
function isAbsoluteUrl(input) {
  // Absolute URLs start with a scheme like `https:` or `mailto:`. Case-
  // insensitive per RFC 3986. Reject inputs that only look like they have
  // a scheme (e.g. `javascript:alert(1)`) later; here we just detect shape.
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(input);
}

/**
 * @param {string} defaultTo
 * @param {string} reason
 * @returns {SafeRedirectResult}
 */
function unsafe(defaultTo, reason) {
  return { safe: false, url: defaultTo, reason };
}

/**
 * True when a path starting with `/` sends the browser to another host: `//host`
 * as written, or once dot segments resolve (`/..//host`).
 *
 * @param {string} path
 * @returns {boolean}
 */
function isProtocolRelative(path) {
  return path.startsWith('//') || new URL(path, 'http://x').pathname.startsWith('//');
}

/**
 * Validate and copy the options into a policy. Keys that are absent take the
 * value from `base`.
 *
 * @param {SafeRedirectOptions} options
 * @param {Readonly<RedirectPolicy>} base
 * @returns {RedirectPolicy}
 */
function compilePolicy(options, base) {
  if (!isObject(options)) {
    throw invalidArgument(`safeRedirect: options must be an object; got ${options === null ? 'null' : typeof options}`);
  }
  const defaultTo = options.defaultTo ?? base.defaultTo;
  const allowedSchemes = normalizeSchemes(options.allowedSchemes) ?? base.allowedSchemes;
  const allowedHosts = normalizeHosts(options.allowedHosts) ?? base.allowedHosts;
  const allowRelative = (options.allowRelative ?? base.allowRelative) !== false;

  // Even the fallback shouldn't be attacker-friendly — reject configs that
  // set a defaultTo we ourselves wouldn't produce.
  if (
    typeof defaultTo !== 'string' ||
    !defaultTo.startsWith('/') ||
    ILLEGAL_CHARS.test(defaultTo) ||
    isProtocolRelative(defaultTo)
  ) {
    throw invalidArgument(
      `safeRedirect: defaultTo must be a same-origin path starting with a single '/', without whitespace or backslashes; got ${JSON.stringify(defaultTo)}`,
    );
  }
  return { defaultTo, allowedSchemes, allowedHosts, allowRelative };
}

/**
 * @param {unknown} input
 * @param {Readonly<RedirectPolicy>} policy
 * @returns {SafeRedirectResult}
 */
function checkTarget(input, policy) {
  const { defaultTo, allowedSchemes, allowedHosts, allowRelative } = policy;

  if (typeof input !== 'string' || input.length === 0) {
    return unsafe(defaultTo, 'empty');
  }

  // Any whitespace, control char, or backslash disqualifies the input.
  // Whitespace can smuggle a scheme prefix past naive checks; backslashes
  // are treated as forward-slashes by some browsers on Windows.
  if (ILLEGAL_CHARS.test(input)) {
    return unsafe(defaultTo, 'illegal-chars');
  }

  // Protocol-relative URLs (`//evil.com/x`) look like paths but browsers
  // send you cross-origin. Reject with prejudice.
  if (input.startsWith('//')) {
    return unsafe(defaultTo, 'protocol-relative');
  }

  // Same-origin relative URL — must start with a single `/`.
  if (input.startsWith('/')) {
    if (!allowRelative) {
      return unsafe(defaultTo, 'relative-not-allowed');
    }
    // Resolve dot segments the way the browser will: `/..//evil.com`
    // collapses to the protocol-relative `//evil.com`.
    const resolved = new URL(input, 'http://x');
    // Encoded `/` or `\` in the path survive the browser but become
    // separators once a proxy or a later `res.redirect(req.path)` decodes
    // them. In the query string or fragment they are ordinary data (a
    // nested return URL, an OAuth `redirect_uri`), so only the path is checked.
    if (/%(2f|5c)/i.test(resolved.pathname)) {
      return unsafe(defaultTo, 'illegal-chars');
    }
    if (resolved.pathname.startsWith('//')) {
      return unsafe(defaultTo, 'protocol-relative');
    }
    return { safe: true, url: resolved.pathname + resolved.search + resolved.hash };
  }

  if (!isAbsoluteUrl(input)) {
    // Bare token like `foo/bar` — ambiguous, could be a relative-to-current
    // path. We refuse; callers who genuinely want that can prepend `/`.
    return unsafe(defaultTo, 'malformed');
  }

  let parsed;
  try {
    parsed = new URL(input);
  } catch {
    return unsafe(defaultTo, 'malformed');
  }

  const scheme = parsed.protocol.slice(0, -1).toLowerCase(); // strip trailing ':'
  if (HARD_BAN_SCHEMES.has(scheme) || !allowedSchemes.has(scheme)) {
    return unsafe(defaultTo, 'scheme');
  }

  // https://evil.com@app.example.com/… — the browser navigates to
  // app.example.com, but a naive log or UI shows `evil.com` first.
  // We never accept userinfo, whether or not the host is in the allowlist.
  if (parsed.username || parsed.password) {
    return unsafe(defaultTo, 'userinfo');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!isValidHostname(hostname) || !allowedHosts || !allowedHosts.some(p => hostMatches(hostname, p))) {
    return unsafe(defaultTo, 'host');
  }

  return { safe: true, url: parsed.toString() };
}

/**
 * Build a {@link safeRedirect} guard once and reuse it: the options are
 * validated and copied here, so a bad configuration fails at boot and changing
 * the object afterwards has no effect.
 *
 *   const redirect = createSafeRedirect({ allowedHosts: ['app.example.com'] })
 *   res.redirect(redirect(req.query.next).url)
 *   res.redirect(redirect(req.query.next, { defaultTo: '/dashboard' }).url)
 *
 * Overrides are part of your configuration — never build them from request data.
 *
 * @param {SafeRedirectOptions} [options]
 * @returns {SafeRedirector}
 */
export function createSafeRedirect(options = {}) {
  const policy = compilePolicy(options, DEFAULT_POLICY);
  return (target, overrides) => checkTarget(target, overrides ? compilePolicy(overrides, policy) : policy);
}

/**
 * Guard against open-redirect abuse.
 *
 * Given a user-supplied redirect target (e.g. `?next=...`), return either
 * that target (if it passes every check) or a safe fallback. Never trust
 * the input value on its own — always redirect to `result.url`.
 *
 *   const result = safeRedirect(req.query.next, {
 *     allowedHosts: ['app.example.com', '*.example.com'],
 *     defaultTo: '/dashboard',
 *   })
 *   if (!result.safe) log.warn({ reason: result.reason, next: req.query.next })
 *   res.redirect(result.url)
 *
 * Rejected inputs (the returned `reason` codes):
 *   - `empty`               — missing / non-string
 *   - `illegal-chars`       — whitespace, control chars, backslashes, or an
 *                             encoded `/` or `\` (`%2f`, `%5c`) in a path
 *   - `protocol-relative`   — `//evil.com/foo` (browsers resolve to host),
 *                             also after dot segments: `/..//evil.com`
 *   - `relative-not-allowed`— path input while `allowRelative: false`
 *   - `malformed`           — URL constructor threw
 *   - `scheme`              — scheme not in allowlist, or hard-banned
 *   - `userinfo`            — `https://evil@safe.com` phishing trick
 *   - `host`                — hostname not in `allowedHosts`, or not a valid
 *                             DNS name / IP literal (`*`, `_`, trailing dot)
 *
 * @param {unknown} input                           The user-supplied redirect target.
 * @param {SafeRedirectOptions} [options]
 * @returns {SafeRedirectResult}
 */
export function safeRedirect(input, options = {}) {
  return createSafeRedirect(options)(input);
}
