/**
 * Request readers tolerant of both Node `IncomingMessage` (headers dict)
 * and WHATWG `Request` (`.headers.get`).
 */

import { isFunction } from '@exortek/shared/predicates';

import { parseCookies } from '../cookie.js';

// Where `verify` caches its answer on the request object.
export const SESSION_CACHE = '__exortekSession';

/**
 * @param {any} req
 * @param {string} name    Lower-case header name.
 * @returns {any}          Raw header value, or `undefined` / `null` when absent.
 */
export function readHeader(req, name) {
  const headers = req?.headers;
  if (!headers) {
    return undefined;
  }
  if (isFunction(headers.get)) {
    return headers.get(name);
  }
  return headers[name] ?? (name === 'cookie' ? headers.Cookie : undefined);
}

/**
 * @param {any} req
 * @param {string} name    Cookie name.
 * @returns {string | undefined}
 */
export function readCookie(req, name) {
  const header = readHeader(req, 'cookie');
  return header ? parseCookies(header)[name] : undefined;
}

/**
 * Split a `config.cookie` object into the cookie name and the options
 * handed to the serialiser.
 *
 * @param {(import('../cookie.js').CookieOptions & { name?: string }) | undefined} cookie
 * @param {string} defaultName
 * @returns {{ name: string, options: import('../cookie.js').CookieOptions }}
 */
export function splitCookieConfig(cookie, defaultName) {
  const name = cookie?.name ?? defaultName;
  const options = { ...cookie };
  delete options.name;
  return { name, options };
}
