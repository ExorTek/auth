/**
 * Internal HTTP client for the RP flow — token exchange, userinfo,
 * discovery, revocation. Node 22's global `fetch` (undici) only; no
 * third-party HTTP dependency.
 *
 * Transport guards come from the shared `fetchCapped` (also used by
 * `@exortek/jwks`):
 *   - one timeout over the request AND the body read,
 *   - `redirect: 'manual'` — a redirect from a token/userinfo endpoint is
 *     never legitimate and is an SSRF lever, so we refuse it,
 *   - `content-length` pre-check + a streaming cap at `maxResponseSize`,
 *   - non-2xx → a typed {@link OAuth2Error} with a caller-chosen code,
 *   - `JSON.parse` guarded so a malformed body is a typed error, not a
 *     raw `SyntaxError`.
 */
import { fetchJsonCapped, redactUrl } from '@exortek/shared/fetch-capped';
import { isArray, isObject, isString, isInteger } from '@exortek/shared/predicates';
import { ErrorCode, OAuth2Error } from './errors.js';
import { invalidArgument } from './guards.js';

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_RESPONSE_SIZE = 1_048_576; // 1 MB
/** The longest delay `setTimeout` honours (2^31 - 1 ms). */
const MAX_TIMER_MS = 2_147_483_647;

/**
 * @typedef {Object} HttpOptions
 * @property {number} [timeout]          request timeout in ms (default 8000)
 * @property {number} [maxResponseSize]  max response bytes accepted (default 1 MB)
 * @property {AbortSignal} [signal]      caller-provided signal, combined with the timeout
 * @property {Record<string, string>} [headers]  extra request headers
 * @property {typeof fetch} [fetchImpl]  `fetch` override (tests / proxies)
 * @property {string} [errorCode]        {@link ErrorCode} used for a non-2xx response
 */

/**
 * Run a `fetch` with the shared timeout / SSRF / size guards and return
 * the parsed JSON body. Network and timeout failures surface as
 * `NETWORK_ERROR`; a non-2xx response as `options.errorCode`.
 *
 * @param {string} url
 * @param {RequestInit} init
 * @param {HttpOptions} [options]
 * @returns {Promise<Record<string, unknown>>}
 */
async function requestJson(url, init, options = {}) {
  const {
    timeout = DEFAULT_TIMEOUT_MS,
    maxResponseSize = DEFAULT_MAX_RESPONSE_SIZE,
    signal: externalSignal,
    errorCode = ErrorCode.NETWORK_ERROR,
    fetchImpl,
  } = options;
  // Checked here, where every caller's options meet: NaN, a string or 0
  // would otherwise surface as a raw TypeError from the fetch guard.
  if (!isInteger(timeout) || timeout <= 0 || timeout > MAX_TIMER_MS) {
    throw invalidArgument(`timeout must be an integer between 1 and ${MAX_TIMER_MS} ms`);
  }
  if (!isInteger(maxResponseSize) || maxResponseSize <= 0) {
    throw invalidArgument('maxResponseSize must be a positive integer');
  }

  const {
    response: res,
    body: parsed,
    invalidJson,
  } = await fetchJsonCapped(url, init, {
    timeoutMs: timeout,
    maxBytes: maxResponseSize,
    signal: externalSignal,
    fetchImpl,
    fail: (reason, message, cause) =>
      reason === 'timeout' || reason === 'network'
        ? new OAuth2Error(ErrorCode.NETWORK_ERROR, message, { cause })
        : new OAuth2Error(errorCode, reason === 'too_large' ? `${message} (maxResponseSize)` : message),
  });

  if (invalidJson) {
    throw new OAuth2Error(errorCode, `${redactUrl(url)} responded with a non-JSON body`);
  }
  // An empty body (a revocation 200) reads as `{}`.
  const body = parsed === undefined ? {} : parsed;

  if (!res.ok) {
    // OAuth error responses carry a machine-readable `error` field
    // (RFC 6749 §5.2); surface it in the message so callers can see why.
    const detail = isObject(body) && isString(body.error) ? `: ${body.error}` : '';
    // Without the query: a custom endpoint may carry a secret there.
    throw new OAuth2Error(errorCode, `${redactUrl(url)} responded with ${res.status}${detail}`, {
      details: isObject(body) ? body : undefined,
    });
  }

  // Preserve arrays as well as objects — some endpoints (e.g. GitHub's
  // /user/emails) return a JSON array. Primitives collapse to `{}`.
  return /** @type {Record<string, unknown>} */ (isObject(body) || isArray(body) ? body : {});
}

/**
 * `POST` an `application/x-www-form-urlencoded` body and parse the JSON
 * response — the token, PAR, and revocation endpoints. `params` values
 * are URL-encoded by {@link URLSearchParams}.
 *
 * @param {string} url
 * @param {Record<string, string>} params
 * @param {HttpOptions} [options]
 * @returns {Promise<Record<string, unknown>>}
 */
export function postForm(url, params, options = {}) {
  return requestJson(
    url,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
        ...options.headers,
      },
      body: new URLSearchParams(params).toString(),
    },
    { ...options, errorCode: options.errorCode ?? ErrorCode.TOKEN_EXCHANGE_FAILED },
  );
}

/**
 * `GET` a JSON resource, optionally with a bearer token — the userinfo
 * and discovery endpoints.
 *
 * @param {string} url
 * @param {{ token?: string }} [auth]
 * @param {HttpOptions} [options]
 * @returns {Promise<Record<string, unknown>>}
 */
export function getJson(url, auth = {}, options = {}) {
  /** @type {Record<string, string>} */
  const headers = { accept: 'application/json', ...options.headers };
  if (auth.token) {
    headers.authorization = `Bearer ${auth.token}`;
  }
  return requestJson(
    url,
    { method: 'GET', headers },
    { ...options, errorCode: options.errorCode ?? ErrorCode.USERINFO_FAILED },
  );
}
