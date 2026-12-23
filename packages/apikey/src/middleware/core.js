/**
 * Adapter-kit core for `@exortek/apikey` middleware.
 *
 * The framework-neutral logic lives here. The Express and Fastify
 * adapters (`middleware/express.js`, `middleware/fastify.js`) are
 * thin translators: request → `AdapterContext`, then hand off to
 * `runApiKey`, then translate the returned `AdapterResult` back into
 * the framework's own reply / next call.
 *
 * External integrators writing their own framework binding only need
 * to implement the two-line translation — every auth decision,
 * error-code, and header choice already lives here.
 */

import { parseBearer } from '@exortek/shared/http';
import { isFunction, isString, isUndefined } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';
import { verifyApiKey } from '../index.js';

/**
 * @typedef {object} AdapterContext
 * @property {(name: string) => string | undefined} getHeader
 * @property {string} [method]
 *   Not read by the package. Passed through for `tokenFromRequest` and
 *   `onFailure` callbacks.
 * @property {string} [ip]
 *   Not read by the package. Passed through for `tokenFromRequest` and
 *   `onFailure` callbacks, for example to log the caller of a rejected request.
 * @property {Record<string, unknown>} [query]
 */

/**
 * @typedef {object} ApiKeyMiddlewareOptions
 * @property {import('../index.js').ApiKeyStore} store
 * @property {(Buffer | Uint8Array | string)[]} [peppers]
 * @property {string[]} [requiredScopes]
 * @property {string} [expectedPrefix]
 * @property {boolean} [updateLastUsed=false]
 * @property {number} [lastUsedThrottleMs]   see `verifyApiKey` (default 60000)
 * @property {string} [headerName='authorization']
 *   Case-insensitive. The default reads `Authorization: Bearer <key>`;
 *   a `x-api-key` config reads `X-API-Key: <key>` directly.
 * @property {'bearer' | 'raw'} [scheme='bearer']
 *   `'bearer'` expects `Bearer <key>`; `'raw'` uses the header value as-is.
 * @property {boolean} [allowQueryParam=false]
 *   When true, falls back to `?api_key=<key>` if no matching header is
 *   found. Discouraged because query strings leak into access logs and
 *   referer headers — off by default.
 * @property {string} [queryParamName='api_key']
 * @property {string} [attach='apiKey']
 *   Property name attached to the request object on success.
 * @property {(ctx: AdapterContext) => string | undefined} [tokenFromRequest]
 *   Override the default extraction entirely.
 * @property {boolean} [exposeReason=false]
 *   Put the verify failure reason (`not_found`, `bad_secret`, `revoked`, ...)
 *   in the response body. Off by default: telling a client "no such key id"
 *   apart from "wrong secret" is an existence oracle. Read the reason in
 *   `onFailure` for logs instead.
 * @property {(ctx: AdapterContext, result: import('../index.js').VerifyApiKeyResult) => void | Promise<void>} [onFailure]
 *   Called once per rejected request with the real verify result. Its
 *   errors are swallowed, so a broken log sink cannot change the outcome.
 */

/**
 * @typedef {{
 *   verifyResult: import('../index.js').VerifyApiKeyResult,
 *   response?: {
 *     status: number,
 *     body: { error: string, reason?: string },
 *     headers?: Record<string, string>
 *   }
 * }} AdapterResult
 */

const DEFAULT_HEADER = 'authorization';
const DEFAULT_QUERY = 'api_key';

/**
 * Normalize + validate middleware options. Throws `ApiKeyError` on
 * misconfig so the mistake surfaces at boot, not per-request.
 *
 * @param {ApiKeyMiddlewareOptions} options
 */
export function normalizeOptions(options) {
  if (!options || typeof options !== 'object') {
    throw invalidArgument('apiKey middleware options must be an object');
  }
  if (!options.store) {
    throw invalidArgument('apiKey middleware options.store is required');
  }
  if (!isUndefined(options.tokenFromRequest) && !isFunction(options.tokenFromRequest)) {
    throw invalidArgument('apiKey middleware options.tokenFromRequest must be a function when provided');
  }
  if (!isUndefined(options.onFailure) && !isFunction(options.onFailure)) {
    throw invalidArgument('apiKey middleware options.onFailure must be a function when provided');
  }
  const attach = options.attach ?? 'apiKey';
  if (!isString(attach) || attach.length === 0) {
    throw invalidArgument('apiKey middleware options.attach must be a non-empty string');
  }
  return {
    store: options.store,
    peppers: options.peppers,
    requiredScopes: options.requiredScopes,
    expectedPrefix: options.expectedPrefix,
    updateLastUsed: options.updateLastUsed === true,
    lastUsedThrottleMs: options.lastUsedThrottleMs,
    headerName: (options.headerName ?? DEFAULT_HEADER).toLowerCase(),
    scheme: options.scheme ?? 'bearer',
    allowQueryParam: options.allowQueryParam === true,
    queryParamName: options.queryParamName ?? DEFAULT_QUERY,
    attach,
    tokenFromRequest: options.tokenFromRequest,
    exposeReason: options.exposeReason === true,
    onFailure: options.onFailure,
  };
}

/**
 * Extract the raw key from a request context per the configured
 * scheme. Returns `null` when no candidate was found (the caller then
 * responds with 401 `missing_key`).
 *
 * @param {AdapterContext} ctx
 * @param {ReturnType<typeof normalizeOptions>} config
 * @returns {string | null}
 */
export function extractKey(ctx, config) {
  if (config.tokenFromRequest) {
    const custom = config.tokenFromRequest(ctx);
    return isString(custom) && custom.length > 0 ? custom : null;
  }
  const raw = ctx.getHeader(config.headerName);
  if (isString(raw) && raw.length > 0) {
    if (config.scheme === 'bearer') {
      const token = parseBearer(raw.trim());
      if (token) {
        return token;
      }
    } else {
      return raw.trim();
    }
  }
  if (config.allowQueryParam && ctx.query) {
    const q = ctx.query[config.queryParamName];
    if (isString(q) && q.length > 0) {
      return q;
    }
  }
  return null;
}

/**
 * Run the verify against the request. Returns a discriminated result:
 * on success the caller attaches `verifyResult` to the request and
 * proceeds; on failure the caller sends the returned `response`.
 *
 * @param {AdapterContext} ctx
 * @param {ReturnType<typeof normalizeOptions>} config
 * @returns {Promise<AdapterResult>}
 */
export async function runApiKey(ctx, config) {
  const raw = extractKey(ctx, config);
  if (!raw) {
    /** @type {import('../index.js').VerifyApiKeyResult} */
    const verifyResult = { valid: false, reason: 'malformed' };
    await _notify(config, ctx, verifyResult);
    return {
      verifyResult,
      response: _withChallenge(config, { status: 401, body: { error: 'missing_api_key' } }, 'Bearer'),
    };
  }
  const verifyResult = await verifyApiKey(raw, {
    store: config.store,
    peppers: config.peppers,
    requiredScopes: config.requiredScopes,
    expectedPrefix: config.expectedPrefix,
    updateLastUsed: config.updateLastUsed,
    lastUsedThrottleMs: config.lastUsedThrottleMs,
  });
  if (!verifyResult.valid) {
    await _notify(config, ctx, verifyResult);
    const status = _statusFor(verifyResult.reason);
    if (status === 403) {
      const scope = (config.requiredScopes ?? []).join(' ');
      return {
        verifyResult,
        response: _withChallenge(
          config,
          { status, body: _body(config, 'insufficient_scope', verifyResult.reason) },
          `Bearer error="insufficient_scope"${scope ? `, scope="${scope}"` : ''}`,
        ),
      };
    }
    if (status === 503) {
      // The store is down: the key was never judged, so the answer is not
      // `invalid_api_key` and carries no challenge to retry with new
      // credentials.
      return {
        verifyResult,
        response: { status, body: { error: 'service_unavailable', reason: verifyResult.reason } },
      };
    }
    const response = { status, body: _body(config, 'invalid_api_key', verifyResult.reason) };
    return {
      verifyResult,
      response: status === 401 ? _withChallenge(config, response, 'Bearer error="invalid_token"') : response,
    };
  }
  return { verifyResult };
}

// Every key-dependent reason is hidden unless `exposeReason` is set. (A 503
// is answered before this: a store outage tells a caller nothing about any
// key, so its reason is always in the body.)
function _body(/** @type {any} */ config, /** @type {string} */ error, /** @type {string | undefined} */ reason) {
  return config.exposeReason ? { error, reason } : { error };
}

// RFC 6750 section 3 challenge. Only for the bearer scheme: a custom header
// such as X-API-Key has no registered challenge.
function _withChallenge(/** @type {any} */ config, /** @type {any} */ response, /** @type {string} */ challenge) {
  return config.scheme === 'bearer' && !config.tokenFromRequest
    ? { ...response, headers: { 'www-authenticate': challenge } }
    : response;
}

async function _notify(/** @type {any} */ config, /** @type {any} */ ctx, /** @type {any} */ verifyResult) {
  if (!config.onFailure) {
    return;
  }
  try {
    await config.onFailure(ctx, verifyResult);
  } catch {
    // A failing log hook must not turn a rejection into a crash or a pass.
  }
}

function _statusFor(/** @type {string | undefined} */ reason) {
  switch (reason) {
    case 'missing_scope':
      return 403;
    case 'store_unavailable':
      return 503;
    default:
      return 401;
  }
}

/**
 * The context {@link runApiKey} reads, from an Express `req` or a Fastify
 * request: both expose these four the same way.
 *
 * @param {any} req
 */
export function requestContext(req) {
  return {
    getHeader: (/** @type {string} */ name) => req.headers?.[name],
    method: req.method,
    ip: req.ip,
    query: req.query,
  };
}
