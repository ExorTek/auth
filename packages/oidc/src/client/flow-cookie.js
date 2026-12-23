/**
 * Flow-cookie settings shared by the Express and Fastify adapters: the
 * cookie name, its attributes, and the secret that seals the flow session
 * (state, PKCE verifier, nonce, createdAt) so the browser cannot rewrite it.
 */
import { serialiseDeleteCookie } from '@exortek/shared/cookie';
import { isNonEmptyString, isObject, isString } from '@exortek/shared/predicates';
import { ErrorCode, OAuth2Error } from '@exortek/oauth2';

import { invalidArgument } from '../internal/guards.js';

const DEFAULT_COOKIE = 'oidc_flow';
const HOST_PREFIX = '__Host-';

/**
 * @param {unknown} cookie  the adapter's `config.cookie`
 * @param {string} who      adapter name, for error messages
 */
export function resolveFlowCookie(cookie, who) {
  const c = isObject(cookie) ? cookie : {};
  if (!isNonEmptyString(c.secret)) {
    throw invalidArgument(`${who} requires cookie.secret (>= 32 bytes) to seal the flow cookie`);
  }
  if (Buffer.byteLength(c.secret, 'utf8') < 32) {
    throw invalidArgument(`${who}: cookie.secret must be at least 32 bytes`);
  }
  // The OP sends the browser back with a cross-site redirect, which never
  // carries a SameSite=Strict cookie: every login would fail.
  if (isString(c.sameSite) && c.sameSite.toLowerCase() === 'strict') {
    throw invalidArgument(`${who}: cookie.sameSite 'strict' cannot work, the OP's redirect back never carries it`);
  }
  const secure = c.secure ?? true;
  const path = c.path ?? '/';
  // `__Host-` blocks cookie tossing from sibling subdomains; it needs
  // Secure and Path=/, so a plain-http loopback setup keeps the bare name.
  const name = isNonEmptyString(c.name)
    ? c.name
    : secure && path === '/'
      ? `${HOST_PREFIX}${DEFAULT_COOKIE}`
      : DEFAULT_COOKIE;
  return {
    name,
    secret: c.secret,
    seal: /** @type {'sign' | 'jwe'} */ (c.seal === 'jwe' ? 'jwe' : 'sign'),
    options: {
      httpOnly: true,
      sameSite: c.sameSite ?? 'lax',
      secure,
      path,
      maxAge: c.maxAge ?? 600,
    },
  };
}

/**
 * The `Set-Cookie` value that expires the flow cookie, with the attributes
 * it was set with: a browser that refuses a Secure cookie over
 * http://localhost would otherwise never clear it.
 *
 * @param {{ name: string, options: { path: string, secure: boolean, sameSite: string, httpOnly: boolean } }} flowCookie
 * @returns {string}
 */
export function expireFlowCookie({ name, options }) {
  const { path, secure, sameSite, httpOnly } = options;
  return serialiseDeleteCookie(name, /** @type {any} */ ({ path, secure, sameSite, httpOnly }));
}

/** The flow cookie is missing, expired or was tampered with. */
export function missingFlowCookie() {
  return new OAuth2Error(ErrorCode.MISSING_STATE, 'missing or tampered flow cookie');
}

// A callback refused for one of these was never tied to the flow cookie
// this browser holds (a link from someone else's flow, a second tab):
// expiring the cookie would cancel the login this browser has in progress.
/** @type {Set<string>} */
const NOT_THIS_FLOW = new Set([ErrorCode.STATE_MISMATCH, ErrorCode.SESSION_MISMATCH, ErrorCode.CONTEXT_MISMATCH]);

/**
 * Whether a failed callback should expire the flow cookie.
 *
 * @param {unknown} error
 * @returns {boolean}
 */
export function clearsFlowCookie(error) {
  return !(error instanceof OAuth2Error && NOT_THIS_FLOW.has(error.code));
}

/**
 * What the flow cookie carries from the start to the callback: the flow
 * session, and the authentication requirements of this one request, so the
 * callback enforces a per-request `max_age` / `acr_values` the user could
 * strip from the authorization URL or the OP could ignore.
 *
 * @param {string} session
 * @param {{ maxAge?: unknown, acrValues?: unknown }} options  what `client.authorize` was given
 * @returns {string}
 */
export function packFlow(session, options) {
  return JSON.stringify({ session, maxAge: options.maxAge, acrValues: options.acrValues });
}

/**
 * @param {string | undefined} opened  the unsealed cookie value
 * @returns {{ session: string, maxAge?: number, acrValues?: string }}
 */
export function unpackFlow(opened) {
  let flow;
  try {
    flow = JSON.parse(String(opened));
  } catch {
    throw missingFlowCookie();
  }
  if (!isObject(flow) || !isNonEmptyString(flow.session)) {
    throw missingFlowCookie();
  }
  return /** @type {{ session: string, maxAge?: number, acrValues?: string }} */ (flow);
}
