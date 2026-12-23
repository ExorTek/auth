import { isFunction, isString } from '@exortek/shared/predicates';

import { isSameOrigin } from '../redirect/index.js';

// -------------------------------------------------------------------
// Framework-neutral runners.
//
// Each adapter (`express.js`, `fastify.js`)
// builds a small `AdapterContext` from its native request/response and
// hands it to these runners. Runners read the request via `ctx.method`
// / `ctx.getHeader` / `ctx.cookies` and write via `ctx.setHeader` /
// `ctx.setCookie` / `ctx.json` / `ctx.noContent`. Return values:
//
//   - `null | undefined` — the concern did not terminate the response;
//     the caller should continue the middleware chain.
//   - anything truthy — the concern terminated (deny / preflight); the
//     caller should stop the chain (Express: skip `next()`; Fastify:
//     the reply is already sent).
// -------------------------------------------------------------------

/**
 * @typedef {object} AdapterContext
 * @property {() => string} method  Uppercased HTTP method.
 * @property {(name: string) => string | undefined} getHeader
 *   Case-insensitive header lookup on the request.
 * @property {() => Record<string, string>} cookies
 *   Parsed request cookies.
 * @property {() => string | undefined} ownOrigin
 *   The origin this request was addressed to (`scheme://host[:port]`), built
 *   by {@link requestOrigin} from the framework's view of scheme and host, so
 *   `X-Forwarded-*` counts only when the framework's trust-proxy setting says so.
 * @property {() => unknown} body
 *   Parsed request body (or undefined) — used by the CSRF form-field
 *   fallback when a token isn't in the header.
 * @property {(name: string, value: string) => void} setHeader
 *   Overwrite (or first-write) a response header.
 * @property {(name: string, value: string) => void} setHeaderIfAbsent
 *   Set a response header only if it isn't already present.
 * @property {(name: string, value: string) => void} setHeaderAtSend
 *   Set a response header now and again as the response is sent, over
 *   whatever the handler set meanwhile.
 * @property {(cookieName: string, cookieValue: string, cookieOptions: object) => void} setCookie
 *   Append a `Set-Cookie` header (or use the framework's native cookie
 *   API where available, e.g. Fastify's `reply.setCookie`).
 * @property {(status: number, body: unknown, extraHeaders?: Record<string, string>) => unknown} json
 *   Terminal response with a JSON body. Returns whatever the framework
 *   expects the middleware to return (Express/Fastify: undefined).
 * @property {(status: number, extraHeaders?: Record<string, string>) => unknown} noContent
 *   Terminal response with no body.
 * @property {() => string | undefined} ip
 *   Best-effort client IP (frameworks resolve this differently).
 * @property {() => unknown} rawReq
 *   Escape hatch for user callbacks (`keyGenerator`, `tokenFromRequest`)
 *   that expect the framework-native request object.
 * @property {() => unknown} rawRes
 *   Escape hatch for `onDenied`.
 * @property {() => boolean} responded
 *   True once the response has been sent or ended.
 * @property {(key: string, value: unknown) => void} decorate
 *   Attach state to the request/context for later handlers
 *   (e.g. `req.csrfToken = () => ...`).
 */

/**
 * Apply the response-header map. Returns nothing (never terminates).
 *
 * @param {ReadonlyArray<[string, string]>} entries  From `Object.entries(buildHeaders(...))`.
 * @param {AdapterContext} ctx
 */
export async function runHeaders(entries, ctx) {
  for (const [k, v] of entries) {
    ctx.setHeaderIfAbsent(k, v);
  }
}

/**
 * Join the framework's scheme and host into an origin. A host that carries
 * anything beyond `host[:port]` (userinfo, path, query) yields `undefined`, so
 * it can never compare equal to an `Origin` header.
 *
 * @param {string | undefined} protocol
 * @param {string | undefined} host
 * @returns {string | undefined}
 */
export function requestOrigin(protocol, host) {
  if (!isString(protocol) || !isString(host) || /[\s/\\?#@]/.test(host)) {
    return undefined;
  }
  return `${protocol}://${host}`;
}

/**
 * A request whose `Origin` is the server's own origin is not cross-origin: it
 * passes through with no CORS headers, whatever the allowlist says. Browsers
 * send `Origin` on same-origin POST / `fetch`, so the allowlist alone would
 * refuse the app's own pages.
 *
 * @param {ReturnType<typeof import('../cors/index.js').cors>} corsCheck
 * @param {AdapterContext} ctx
 * @param {ReadonlyArray<[string, string]> | null} [staticHeaders]
 *   Response-header map to fold into a preflight response so a preflight
 *   also carries the security headers the caller expects on every reply.
 * @returns {Promise<unknown>}   Response value (truthy → terminated) or null.
 */
export async function runCors(corsCheck, ctx, staticHeaders = null) {
  const origin = ctx.getHeader('origin');
  if (origin && isSameOrigin(origin, ctx.ownOrigin())) {
    // Still keyed on Origin: a shared cache must not replay this CORS-less
    // response to a cross-origin caller.
    ctx.setHeader('Vary', 'Origin');
    return null;
  }
  const verdict = corsCheck({
    method: ctx.method(),
    origin,
    requestMethod: ctx.getHeader('access-control-request-method'),
    requestHeaders: ctx.getHeader('access-control-request-headers'),
  });
  const d = /** @type {import('../cors/index.js').CorsDecision} */ (
    verdict && isFunction(/** @type {any} */ (verdict).then) ? await verdict : verdict
  );
  if (d.preflight) {
    const merged = { ...d.headers };
    if (staticHeaders) {
      for (const [k, v] of staticHeaders) {
        merged[k] = merged[k] ?? v;
      }
    }
    return ctx.noContent(d.status ?? 204, merged);
  }
  for (const [k, v] of Object.entries(d.headers)) {
    ctx.setHeader(k, v);
  }
  if (!d.allowed && origin) {
    return ctx.json(403, { error: 'ForbiddenOrigin' });
  }
  return null;
}
