/**
 * HTTP primitives shared by the framework adapters: header reads and writes,
 * `Set-Cookie`, response writers. Request shaping and Fastify plugin metadata
 * are in `./express-adapter.js` and `./fastify-adapter.js`.
 */

import { isArray, isFunction, isObject, isString } from './predicates.js';

/**
 * @typedef {object} RawHttpRequest
 * @property {string} method
 * @property {string} url
 * @property {Record<string, string | string[]>} headers
 * @property {string | undefined} ip
 * @property {any} query  as the framework parsed it
 * @property {any} body   as the framework parsed it
 */

/**
 * One request header by case-insensitive name. A repeated header that arrives
 * as an array yields its first value.
 *
 * @param {Record<string, any>} headers  Node's lower-cased request headers
 * @param {string} name
 * @returns {string | undefined}
 */
export function readHeader(headers, name) {
  const value = headers[name.toLowerCase()];
  return isArray(value) ? value[0] : value;
}

/**
 * Append a `Set-Cookie` value to an existing header value, returning
 * whatever shape the caller should hand back to their framework.
 *
 *   undefined → value (string)
 *   string    → [existing, value]
 *   string[]  → [...existing, value]
 *
 * Multiple `Set-Cookie` values on one response are legal (RFC 7230
 * §3.2.2). Every framework this repo targets accepts an array as the
 * canonical multi-cookie form. Do not hand a merged array to Fastify's
 * `reply.header` (it appends), use {@link appendSetCookieFastify}.
 *
 * @param {string | string[] | undefined | null} existing
 * @param {string} value
 * @returns {string | string[]}
 */
export function appendSetCookieHeader(existing, value) {
  if (!existing) {
    return value;
  }
  return Array.isArray(existing) ? [...existing, value] : [existing, value];
}

/**
 * Add a `Set-Cookie` value to an Express response without dropping the
 * cookies already on it. `res.setHeader` replaces the header, so use
 * `res.appendHeader` where present, else merge with the current value.
 *
 * @param {any} res
 * @param {string} value
 * @returns {void}
 */
export function appendSetCookieExpress(res, value) {
  if (isFunction(res.appendHeader)) {
    res.appendHeader('Set-Cookie', value);
  } else {
    res.setHeader('Set-Cookie', appendSetCookieHeader(res.getHeader('Set-Cookie'), value));
  }
}

/**
 * Add a `Set-Cookie` value to a Fastify reply. `reply.header` already
 * appends for `set-cookie`, so pass only the new value: merging it with
 * the existing header first would emit the earlier cookies twice.
 *
 * @param {any} reply
 * @param {string} value
 * @returns {void}
 */
export function appendSetCookieFastify(reply, value) {
  reply.header('set-cookie', value);
}

/**
 * Merge a `Vary` value into an existing one. Setting `Vary` with a plain
 * `setHeader` replaces it, which drops whatever an earlier middleware added
 * (`Accept-Encoding`, `Origin`, client hints) and lets a shared cache serve
 * one variant to every client. Tokens are unioned case-insensitively, the
 * first spelling wins, and `*` absorbs everything.
 *
 * @param {string | number | string[] | undefined | null} existing
 * @param {string} value
 * @returns {string}
 */
export function mergeVary(existing, value) {
  const split = (/** @type {string | number | string[] | undefined | null} */ v) =>
    (Array.isArray(v) ? v.join(',') : String(v ?? ''))
      .split(',')
      .map(t => t.trim())
      .filter(Boolean);
  const out = [];
  const seen = new Set();
  for (const token of [...split(existing), ...split(value)]) {
    if (token === '*') {
      return '*';
    }
    const key = token.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(token);
    }
  }
  return out.join(', ');
}

/**
 * Parse an `Authorization: Bearer <token>` header. Case-insensitive on the
 * scheme (RFC 7235 §2.1). Returns the token, or `null` when the header is
 * missing / malformed / uses a different scheme.
 *
 * @param {string | undefined | null} headerValue
 * @returns {string | null}
 */
export function parseBearer(headerValue) {
  if (!isString(headerValue)) {
    return null;
  }
  const idx = headerValue.indexOf(' ');
  if (idx < 0) {
    return null;
  }
  const scheme = headerValue.slice(0, idx).toLowerCase();
  if (scheme !== 'bearer') {
    return null;
  }
  const token = headerValue.slice(idx + 1).trim();
  return token.length ? token : null;
}

/**
 * Request headers with lower-cased names and string values. A repeated header
 * arrives as an array and is joined per RFC 9110 §5.3.
 *
 * @param {Record<string, unknown> | undefined | null} headers
 * @returns {Record<string, string>}
 */
export function normalizeHeaders(headers) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!isObject(headers)) {
    return out;
  }
  for (const [name, value] of Object.entries(headers)) {
    out[name.toLowerCase()] = isArray(value) ? value.join(', ') : String(value);
  }
  return out;
}

/**
 * Lower-case the names of response headers, keeping the values, so a later
 * `content-type` or `location` replaces the caller's instead of duplicating it.
 *
 * @param {Record<string, string> | undefined | null} headers
 * @returns {Record<string, string>}
 */
export function lowerCaseHeaderNames(headers) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!isObject(headers)) {
    return out;
  }
  for (const [name, value] of Object.entries(headers)) {
    out[name.toLowerCase()] = /** @type {string} */ (value);
  }
  return out;
}

/**
 * The path portion of an endpoint URL (absolute or already a path), used by
 * framework adapters to mount a route where the metadata says it lives.
 *
 * @param {unknown} url
 * @returns {string}
 */
export function pathOf(url) {
  if (!isString(url)) {
    return '/';
  }
  try {
    return new URL(url).pathname;
  } catch {
    return url.startsWith('/') ? url : `/${url}`;
  }
}

/**
 * The query parameters of a request target or URL, without needing a base.
 * How a repeated name collapses is the caller's rule.
 *
 * @param {string | undefined} url
 * @returns {URLSearchParams}
 */
export function queryParamsOf(url) {
  const at = typeof url === 'string' ? url.indexOf('?') : -1;
  return new URLSearchParams(at === -1 ? '' : /** @type {string} */ (url).slice(at + 1));
}

/**
 * Write a framework-neutral `{ status, headers, body }` to an Express response.
 * The body is already serialized.
 *
 * @param {any} res
 * @param {{ status: number, headers: Record<string, string | string[]>, body?: unknown }} out
 * @returns {void}
 */
export function sendExpressResponse(res, out) {
  res.status(out.status);
  for (const [name, value] of Object.entries(out.headers)) {
    res.setHeader(name, value);
  }
  res.send(out.body);
}

/**
 * {@link sendExpressResponse} for a Fastify reply. Returns the reply: an
 * async route handler must return it, or Fastify sends a second time while
 * slow `onSend` hooks still hold the response.
 *
 * @param {any} reply
 * @param {{ status: number, headers: Record<string, string | string[]>, body?: unknown }} out
 * @returns {any} the reply
 */
export function sendFastifyResponse(reply, out) {
  reply.status(out.status);
  for (const [name, value] of Object.entries(out.headers)) {
    reply.header(name, value);
  }
  return reply.send(out.body);
}

/**
 * Answer with a JSON body on a plain Node (or Express) response.
 *
 * @param {any} res
 * @param {number} status
 * @param {unknown} body
 * @returns {void}
 */
export function sendNodeJson(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/**
 * Whether a host name, as `URL.hostname` reports it, is the loopback host:
 * the one place where plain http stays acceptable for local development.
 *
 * @param {string} hostname
 * @returns {boolean}
 */
export function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(hostname);
}
