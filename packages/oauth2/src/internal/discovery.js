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
 * Every caller gets its own copy of the cached document.
 *
 * The issuer must be https, or http on a loopback host for local test
 * servers; only such a loopback issuer may name http (loopback) endpoints.
 * An app that discovers an issuer taken from user input ("bring your own
 * IdP") passes `allowHost`, which gates the issuer before the request and
 * every endpoint of the document.
 */
import { isFunction, isNonEmptyString, isUndefined } from '@exortek/shared/predicates';
import { parseDuration } from '@exortek/shared/duration';

import { ErrorCode, OAuth2Error } from './errors.js';
import { getJson } from './http.js';
import { isLoopbackHost } from './redirect-uri.js';
import { invalidArgument } from './guards.js';

const WELL_KNOWN = '/.well-known/openid-configuration';
const ENDPOINT_KEYS = [
  'authorization_endpoint',
  'token_endpoint',
  'userinfo_endpoint',
  'jwks_uri',
  'revocation_endpoint',
];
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
 * @typedef {(hostname: string, url: string) => boolean} AllowHost
 *
 * @typedef {Object} DiscoverOptions
 * @property {string|number} [ttl]        how long a cached document is reused (default 24h)
 * @property {number} [timeout]           request timeout in milliseconds
 * @property {typeof fetch} [fetchImpl]   `fetch` override (tests / proxies)
 * @property {AllowHost} [allowHost]      gate for the issuer host (checked before any request) and for the
 *   host of every endpoint in the document; pass it whenever the issuer comes from user input
 */

/**
 * Resolve the discovery document for `issuer`.
 *
 * @param {string} issuer
 * @param {DiscoverOptions} [options]
 * @returns {Promise<DiscoveryDocument>}  a copy the caller may change
 */
export async function discover(issuer, options = {}) {
  const issuerUrl = parseIssuer(issuer);
  const { allowHost } = options;
  if (allowHost !== undefined && !isFunction(allowHost)) {
    throw invalidArgument('discover options.allowHost must be a function');
  }
  if (allowHost && !allowHost(issuerUrl.hostname, issuer)) {
    throw invalidArgument(`issuer host ${JSON.stringify(issuerUrl.hostname)} is not allowed`);
  }

  const ttl = !isUndefined(options.ttl) ? parseDuration(/** @type {string | number} */ (options.ttl)) : DEFAULT_TTL_MS;
  const hit = cache.get(issuer);
  let doc;
  if (hit && Date.now() - hit.at < ttl) {
    doc = hit.doc;
  } else {
    // Coalesce concurrent cold fetches for the same issuer onto one promise.
    let pending = inflight.get(issuer);
    if (!pending) {
      pending = fetchDocument(issuer, isLoopbackHost(issuerUrl.hostname), options).finally(() =>
        inflight.delete(issuer),
      );
      inflight.set(issuer, pending);
    }
    doc = await pending;
  }
  if (allowHost) {
    assertAllowedHosts(doc, allowHost);
  }
  return structuredClone(doc);
}

/**
 * The issuer identifier (OIDC Discovery §3): an https URL without
 * credentials, query or fragment; http only on a loopback host.
 *
 * @param {unknown} issuer
 * @returns {URL}
 */
function parseIssuer(issuer) {
  if (!isNonEmptyString(issuer)) {
    throw invalidArgument('issuer must be a non-empty string');
  }
  let url;
  try {
    url = new URL(issuer);
  } catch {
    throw invalidArgument(`issuer ${JSON.stringify(issuer)} is not a valid URL`);
  }
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopbackHost(url.hostname))) {
    throw invalidArgument(`issuer ${JSON.stringify(issuer)} must use https (http only on a loopback host)`);
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '' || /[?#]/.test(issuer)) {
    throw invalidArgument(`issuer ${JSON.stringify(issuer)} must not carry credentials, a query or a fragment`);
  }
  return url;
}

/**
 * @param {DiscoveryDocument} doc
 * @param {AllowHost} allowHost
 */
function assertAllowedHosts(doc, allowHost) {
  for (const key of ENDPOINT_KEYS) {
    const value = doc.raw[key];
    if (isNonEmptyString(value) && !allowHost(new URL(value).hostname, value)) {
      throw new OAuth2Error(
        ErrorCode.DISCOVERY_FAILED,
        `discovery document for ${doc.issuer}: the host of ${key} is not allowed`,
      );
    }
  }
}

/**
 * @param {string} issuer
 * @param {boolean} issuerIsLoopback
 * @param {{ timeout?: number, fetchImpl?: typeof fetch }} options
 * @returns {Promise<DiscoveryDocument>}
 */
async function fetchDocument(issuer, issuerIsLoopback, options) {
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

  for (const key of ENDPOINT_KEYS) {
    assertSecureEndpoint(raw[key], key, url, issuerIsLoopback);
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
 * A discovered endpoint must be https. http is accepted only on a loopback
 * host and only when the issuer itself is on a loopback host, so local test
 * servers keep working while a remote document can neither downgrade the
 * token exchange to cleartext nor point it at the RP's own loopback services.
 *
 * @param {unknown} value
 * @param {string} key
 * @param {string} source
 * @param {boolean} issuerIsLoopback
 */
function assertSecureEndpoint(value, key, source, issuerIsLoopback) {
  if (value === undefined || value === null) {
    return;
  }
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new OAuth2Error(ErrorCode.DISCOVERY_FAILED, `discovery document at ${source} has an invalid ${key}`);
  }
  const loopbackHttp = issuerIsLoopback && url.protocol === 'http:' && isLoopbackHost(url.hostname);
  if (url.protocol !== 'https:' && !loopbackHttp) {
    throw new OAuth2Error(ErrorCode.DISCOVERY_FAILED, `discovery document at ${source}: ${key} must be https`);
  }
}
