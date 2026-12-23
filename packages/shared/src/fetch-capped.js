/**
 * `fetch` for server-to-server metadata calls (JWKS, OAuth token /
 * userinfo / discovery, OIDC metadata) with the guards every such call
 * needs and that are easy to get subtly wrong:
 *
 *   - one deadline over the WHOLE exchange. Clearing the timer once the
 *     headers arrive (the usual pattern) leaves the body read unbounded —
 *     a server that sends headers and then drips the body one byte at a
 *     time holds the caller (and anything awaiting it) indefinitely;
 *   - the body read stops at `maxBytes` while streaming, instead of
 *     buffering everything and measuring afterwards (`Content-Length` is
 *     only a hint, absent on a chunked response);
 *   - redirects are refused (`redirect: 'manual'`): a redirect from a
 *     metadata endpoint is never legitimate and is an SSRF lever.
 *
 * What a status code or a non-JSON body means stays with the caller, which
 * raises its own package error; transport failures go through `fail`.
 */

import { isString } from './predicates.js';

/**
 * @typedef {'timeout' | 'network' | 'redirect' | 'too_large'} FetchFailure
 *
 * @typedef {Object} FetchCappedOptions
 * @property {number} timeoutMs                 deadline for the request AND the body read
 * @property {number} maxBytes                  maximum body bytes buffered
 * @property {AbortSignal} [signal]             caller signal, combined with the deadline
 * @property {typeof fetch} [fetchImpl]         defaults to the global `fetch`
 * @property {(reason: FetchFailure, message: string, cause?: unknown) => Error} fail
 */

/** The statuses that carry a `Location` to follow. A 304 is not one of them. */
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

/**
 * @param {string} url
 * @returns {string | null}  e.g. `'https:'`, or null when `url` does not parse.
 */
function schemeOf(url) {
  try {
    return new URL(url).protocol;
  } catch {
    return null;
  }
}

/** The largest delay `setTimeout` honours; a longer one fires at once. */
const MAX_TIMEOUT_MS = 2_147_483_647;

/**
 * A URL safe to put in an error message or log line: origin and path only.
 * Credentials (`user:pass@`), the query string and the fragment — where
 * tokens usually travel — are dropped.
 *
 * @param {string} url
 * @returns {string}
 */
export function redactUrl(url) {
  try {
    const u = new URL(url);
    return `${u.origin}${u.pathname}`;
  } catch {
    return '[invalid url]';
  }
}

/**
 * ` (CODE)` for an error (or its cause) carrying a system error code such as
 * `ECONNREFUSED`, otherwise an empty string. Nothing else of the error text
 * is shown.
 *
 * @param {unknown} err
 * @returns {string}
 */
function errorCodeHint(err) {
  for (const e of [err, /** @type {any} */ (err)?.cause]) {
    const code = /** @type {any} */ (e)?.code;
    if (isString(code) && /^[A-Z][A-Z0-9_]{1,40}$/.test(code)) {
      return ` (${code})`;
    }
  }
  return '';
}

/**
 * @param {string} url
 * @param {RequestInit} init
 * @param {FetchCappedOptions} options
 * @returns {Promise<{ response: Response, text: string }>}
 */
export async function fetchCapped(url, init, options) {
  const { timeoutMs, maxBytes, signal: externalSignal, fetchImpl = fetch, fail } = options;
  // Both comparisons below are false for NaN, undefined or a string, which
  // would switch the cap off; `setTimeout` fires at once for a NaN or an
  // out-of-range delay. Callers validate their public options, so a bad
  // value here is a programming error.
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
    throw new TypeError(`fetchCapped: maxBytes must be a positive safe integer; got ${String(maxBytes)}`);
  }
  if (typeof timeoutMs !== 'number' || !Number.isFinite(timeoutMs) || timeoutMs <= 0 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new TypeError(`fetchCapped: timeoutMs must be a number in (0, ${MAX_TIMEOUT_MS}]; got ${String(timeoutMs)}`);
  }
  const shown = redactUrl(url);
  // Node's fetch also serves `data:` and `blob:` URLs, and a `jwks_uri` or
  // endpoint taken from remote metadata can be one: only http(s) goes out.
  const scheme = schemeOf(url);
  if (scheme !== 'https:' && scheme !== 'http:') {
    // The rest of such a URL is its payload: only the scheme is shown.
    const what = scheme ? `a ${scheme} URL` : 'an invalid URL';
    throw fail('network', `request to ${what} refused: only http: and https: URLs are fetched`);
  }
  const deadline = new AbortController();
  const timer = setTimeout(() => deadline.abort(), timeoutMs);
  const signal = externalSignal ? AbortSignal.any([deadline.signal, externalSignal]) : deadline.signal;

  try {
    /** @type {Response} */
    let response;
    try {
      response = await fetchImpl(url, { ...init, signal, redirect: 'manual' });
    } catch (err) {
      throw deadline.signal.aborted
        ? fail('timeout', `request to ${shown} timed out after ${timeoutMs}ms`, err)
        : // The underlying message is left out: Node puts the full URL, with
          // its credentials and query string, into it. It stays reachable as
          // `cause`; only a bare system error code (ECONNREFUSED) is shown.
          fail('network', `request to ${shown} failed${errorCodeHint(err)}`, err);
    }

    if (REDIRECT_STATUSES.has(response.status)) {
      await response.body?.cancel().catch(() => {});
      throw fail('redirect', `${shown} returned a redirect (${response.status}) — refused for SSRF safety`);
    }

    const declared = Number(response.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => {});
      throw fail('too_large', `${shown} response exceeds ${maxBytes} bytes (declared ${declared})`);
    }

    let text;
    try {
      text = await readCapped(response, maxBytes, shown, fail);
    } catch (err) {
      if (deadline.signal.aborted) {
        throw fail('timeout', `reading the response from ${shown} timed out after ${timeoutMs}ms`, err);
      }
      throw err;
    }
    return { response, text };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * {@link fetchCapped} plus a guarded `JSON.parse`, so a malformed body is
 * never a raw `SyntaxError`. Status and body shape are the caller's to judge.
 *
 * @param {string} url
 * @param {RequestInit} init
 * @param {FetchCappedOptions} options
 * @returns {Promise<{ response: Response, body: unknown, invalidJson: boolean }>}
 *   `body` is `undefined` for an empty body and when `invalidJson` is true.
 */
export async function fetchJsonCapped(url, init, options) {
  const { response, text } = await fetchCapped(url, init, options);
  if (text.length === 0) {
    return { response, body: undefined, invalidJson: false };
  }
  try {
    return { response, body: JSON.parse(text), invalidJson: false };
  } catch {
    return { response, body: undefined, invalidJson: true };
  }
}

/**
 * @param {Response} response
 * @param {number} limit
 * @param {string} url  already redacted for display
 * @param {FetchCappedOptions['fail']} fail
 * @returns {Promise<string>}
 */
async function readCapped(response, limit, url, fail) {
  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > limit) {
      throw fail('too_large', `${url} response exceeds ${limit} bytes`);
    }
    return text;
  }
  const reader = response.body.getReader();
  /** @type {Uint8Array[]} */
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > limit) {
        throw fail('too_large', `${url} response exceeds ${limit} bytes`);
      }
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  // TextDecoder drops a leading byte order mark, as `Response.text()` does;
  // `Buffer#toString` keeps it and `JSON.parse` then refuses the body.
  return new TextDecoder('utf-8').decode(Buffer.concat(chunks));
}
