/**
 * OpenID Connect / OAuth 2.0 Authorization Server discovery
 * (OIDC Discovery, RFC 8414). Point a provider at its `issuer` and pull
 * `authorization_endpoint` / `token_endpoint` / `jwks_uri` /
 * `userinfo_endpoint` from `/.well-known/openid-configuration` instead
 * of hardcoding them — makes a custom `defineProvider` for Keycloak,
 * Zitadel, Auth0, or Okta a one-liner.
 *
 * Results are cached per issuer with a TTL, for a bounded number of issuers
 * (oldest dropped first); discovery documents are stable and refetched rarely.
 */
import { isNonEmptyString, isUndefined } from '@exortek/shared/predicates';
import { parseDuration } from '@exortek/shared/duration';

import { ErrorCode, OAuth2Error } from './errors.js';
import { getJson } from './http.js';
import { isLoopbackHost } from './redirect-uri.js';
import { invalidArgument } from './guards.js';

const WELL_KNOWN = '/.well-known/openid-configuration';
const DEFAULT_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const MAX_CACHED_ISSUERS = 100;

/** @type {Map<string, { at: number, doc: DiscoveryDocument }>} */
const cache = new Map();

// In-flight fetches, keyed by issuer. A burst of concurrent `discover`
// calls for the same cold issuer share ONE network request instead of
// stampeding the discovery endpoint (thundering herd).
/** @type {Map<string, Promise<DiscoveryDocument>>} */
const inflight = new Map();

/**
 * @typedef {Object} DiscoveryDocument
 * @property {string} issuer
 * @property {string} authorizationEndpoint
 * @property {string} tokenEndpoint
 * @property {string} [userinfoEndpoint]
 * @property {string} [jwksUri]
 * @property {string} [revocationEndpoint]
 * @property {boolean} issParameterSupported  RFC 9207: the AS says it returns `iss`
 * @property {Record<string, unknown>} raw
 */

/**
 * Resolve the discovery document for `issuer`.
 *
 * @param {string} issuer
 * @param {{ ttl?: string|number, timeout?: number, fetchImpl?: typeof fetch }} [options]
 *   `timeout` is in milliseconds; `ttl` is how long a cached document is reused (default 24h).
 * @returns {Promise<DiscoveryDocument>}
 */
export async function discover(issuer, options = {}) {
  if (!isNonEmptyString(issuer)) {
    throw invalidArgument('issuer must be a non-empty string');
  }

  const ttl = !isUndefined(options.ttl) ? parseDuration(/** @type {string | number} */ (options.ttl)) : DEFAULT_TTL_MS;
  const hit = cache.get(issuer);
  if (hit && Date.now() - hit.at < ttl) {
    return hit.doc;
  }

  // Coalesce concurrent cold fetches for the same issuer onto one promise.
  const pending = inflight.get(issuer);
  if (pending) {
    return pending;
  }
  const promise = fetchDocument(issuer, options).finally(() => inflight.delete(issuer));
  inflight.set(issuer, promise);
  return promise;
}

/**
 * @param {string} issuer
 * @param {{ timeout?: number, fetchImpl?: typeof fetch }} options
 * @returns {Promise<DiscoveryDocument>}
 */
async function fetchDocument(issuer, options) {
  // The issuer identifier has no trailing slash (OIDC Discovery §4); the
  // well-known path is appended to it directly.
  const url = `${issuer.replace(/\/$/, '')}${WELL_KNOWN}`;
  const raw = await getJson(
    url,
    {},
    {
      timeout: options.timeout,
      fetchImpl: options.fetchImpl,
      errorCode: ErrorCode.DISCOVERY_FAILED,
    },
  );

  // RFC 9207 / OIDC: the document's own `issuer` must match the one we
  // asked for, or an attacker could redirect discovery to a rogue AS.
  if (!isNonEmptyString(raw.issuer) || raw.issuer !== issuer) {
    throw new OAuth2Error(
      ErrorCode.DISCOVERY_FAILED,
      `discovery document issuer ${JSON.stringify(raw.issuer)} does not match requested issuer ${JSON.stringify(issuer)}`,
    );
  }
  if (!isNonEmptyString(raw.authorization_endpoint) || !isNonEmptyString(raw.token_endpoint)) {
    throw new OAuth2Error(ErrorCode.DISCOVERY_FAILED, `discovery document at ${url} is missing required endpoints`);
  }

  for (const key of [
    'authorization_endpoint',
    'token_endpoint',
    'userinfo_endpoint',
    'jwks_uri',
    'revocation_endpoint',
  ]) {
    assertSecureEndpoint(raw[key], key, url);
  }

  /** @type {DiscoveryDocument} */
  const doc = {
    issuer,
    authorizationEndpoint: raw.authorization_endpoint,
    tokenEndpoint: raw.token_endpoint,
    userinfoEndpoint: isNonEmptyString(raw.userinfo_endpoint) ? raw.userinfo_endpoint : undefined,
    jwksUri: isNonEmptyString(raw.jwks_uri) ? raw.jwks_uri : undefined,
    revocationEndpoint: isNonEmptyString(raw.revocation_endpoint) ? raw.revocation_endpoint : undefined,
    // RFC 9207: when the AS advertises that it returns `iss` on the
    // authorization response, we can require it on the callback — a stripped
    // `iss` then fails instead of silently skipping the mix-up check.
    issParameterSupported: raw.authorization_response_iss_parameter_supported === true,
    raw,
  };

  cache.delete(issuer);
  if (cache.size >= MAX_CACHED_ISSUERS) {
    cache.delete(/** @type {string} */ (cache.keys().next().value));
  }
  cache.set(issuer, { at: Date.now(), doc });
  return doc;
}

/** Clear the discovery cache — test hook. */
export function _clearDiscoveryCache() {
  cache.clear();
  inflight.clear();
}

/**
 * A discovered endpoint must be https (http only for a loopback host, so
 * local test servers keep working). A poisoned document cannot downgrade
 * the token exchange to cleartext.
 *
 * @param {unknown} value
 * @param {string} key
 * @param {string} source
 */
function assertSecureEndpoint(value, key, source) {
  if (value === undefined || value === null) {
    return;
  }
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new OAuth2Error(ErrorCode.DISCOVERY_FAILED, `discovery document at ${source} has an invalid ${key}`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) {
    throw new OAuth2Error(ErrorCode.DISCOVERY_FAILED, `discovery document at ${source}: ${key} must be https`);
  }
}
