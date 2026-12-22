/**
 * Flow-cookie settings shared by the Express and Fastify adapters: the
 * cookie name, its attributes, and the secret that seals the flow session
 * (state, PKCE verifier, nonce, createdAt) so the browser cannot rewrite it.
 */
import { isNonEmptyString, isObject } from '@exortek/shared/predicates';

const DEFAULT_COOKIE = 'oidc_flow';
const HOST_PREFIX = '__Host-';

/**
 * @param {unknown} cookie  the adapter's `config.cookie`
 * @param {string} who      adapter name, for error messages
 */
export function resolveFlowCookie(cookie, who) {
  const c = isObject(cookie) ? cookie : {};
  if (!isNonEmptyString(c.secret)) {
    throw new TypeError(`${who} requires cookie.secret (>= 32 bytes) to seal the flow cookie`);
  }
  if (Buffer.byteLength(c.secret, 'utf8') < 32) {
    throw new TypeError(`${who}: cookie.secret must be at least 32 bytes`);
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
