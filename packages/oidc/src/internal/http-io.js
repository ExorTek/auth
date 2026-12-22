/**
 * Minimal framework-agnostic request/response shapes for the provider
 * handlers. `@exortek/oauth2`'s server keeps its own equivalents private, so
 * oidc has its own, sized to its handful of endpoints (discovery / userinfo /
 * jwks / end-session / check-session). The `./provider/express` and
 * `./provider/fastify` adapters translate native req/res into and out of
 * these.
 *
 * @typedef {object} OidcRequest
 * @property {string} method                       upper-cased HTTP method
 * @property {Record<string, string>} headers      lower-cased header names
 * @property {Record<string, string>} query        parsed query params
 * @property {Record<string, string>} form         params of a form-encoded POST
 * @property {(name: string) => string | undefined} header
 * @property {(name: string) => string | undefined} param   the form on POST, the query otherwise
 *
 * @typedef {object} OidcResponse
 * @property {number} status
 * @property {Record<string, string>} headers
 * @property {string} body
 */
import { isObject } from '@exortek/shared/predicates';

/**
 * Build an {@link OidcRequest} from a raw descriptor `{ method, url, headers,
 * query?, body? }`. Query is taken from `query` when present, else parsed from
 * `url`. `body` is read only for a form-encoded POST.
 *
 * @param {{ method?: string, url?: string, headers?: Record<string, string | string[]>, query?: Record<string, unknown>, body?: string | Record<string, unknown> }} raw
 * @returns {OidcRequest}
 */
export function normalizeRequest(raw = {}) {
  const method = typeof raw.method === 'string' ? raw.method.toUpperCase() : 'GET';

  /** @type {Record<string, string>} */
  const headers = {};
  if (isObject(raw.headers)) {
    for (const [name, value] of Object.entries(raw.headers)) {
      headers[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : String(value);
    }
  }

  let query = {};
  if (isObject(raw.query)) {
    query = firstValues(raw.query);
  } else if (typeof raw.url === 'string') {
    const qIndex = raw.url.indexOf('?');
    if (qIndex !== -1) {
      query = Object.fromEntries(new URLSearchParams(raw.url.slice(qIndex + 1)));
    }
  }
  const form = method === 'POST' && isFormEncoded(headers['content-type']) ? parseForm(raw.body) : {};

  return {
    method,
    headers,
    query,
    form,
    header(name) {
      return headers[String(name).toLowerCase()];
    },
    param(name) {
      // A POST carries its parameters in the body; a query string on it is not read.
      return method === 'POST' ? form[name] : query[name];
    },
  };
}

/**
 * Flatten a framework-parsed params object to one string per name.
 *
 * @param {Record<string, unknown>} params
 * @returns {Record<string, string>}
 */
function firstValues(params) {
  /** @type {Record<string, string>} */
  const out = {};
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) {
      out[name] = Array.isArray(value) ? String(value[0]) : String(value);
    }
  }
  return out;
}

/** @param {string | undefined} contentType */
function isFormEncoded(contentType) {
  return contentType?.split(';', 1)[0].trim().toLowerCase() === 'application/x-www-form-urlencoded';
}

/**
 * A form body, either still a string or already parsed by the framework.
 *
 * @param {string | Record<string, unknown> | undefined} body
 * @returns {Record<string, string>}
 */
function parseForm(body) {
  if (typeof body === 'string') {
    return Object.fromEntries(new URLSearchParams(body));
  }
  return isObject(body) ? firstValues(body) : {};
}

/**
 * A JSON response. Discovery / jwks are cacheable; userinfo passes an explicit
 * `no-store` via `headers`.
 *
 * @param {number} status
 * @param {Record<string, unknown>} payload
 * @param {Record<string, string>} [headers]
 * @returns {OidcResponse}
 */
export function jsonResponse(status, payload, headers = {}) {
  return {
    status,
    headers: { 'content-type': 'application/json', ...lower(headers) },
    body: JSON.stringify(payload),
  };
}

/**
 * The generic 500 an adapter sends when a handler throws — no message, no
 * stack, so internals never leak.
 *
 * @returns {OidcResponse}
 */
export function serverError() {
  return jsonResponse(
    500,
    { error: 'server_error', error_description: 'the server failed to process the request' },
    { 'cache-control': 'no-store' },
  );
}

/**
 * An HTML response (the check-session iframe document).
 *
 * @param {number} status
 * @param {string} html
 * @param {Record<string, string>} [headers]
 * @returns {OidcResponse}
 */
export function htmlResponse(status, html, headers = {}) {
  return {
    status,
    headers: { 'content-type': 'text/html; charset=utf-8', ...lower(headers) },
    body: html,
  };
}

/**
 * A 302 redirect to `location`.
 *
 * @param {string} location
 * @param {Record<string, string>} [headers]
 * @returns {OidcResponse}
 */
export function redirectResponse(location, headers = {}) {
  return { status: 302, headers: { location, ...lower(headers) }, body: '' };
}

/** @param {Record<string, string>} headers */
function lower(headers) {
  /** @type {Record<string, string>} */
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name.toLowerCase()] = value;
  }
  return out;
}
