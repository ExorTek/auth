/**
 * The route table both server adapters register, so Express and Fastify
 * cannot drift apart on which endpoint answers where.
 */
import { pathOf } from '@exortek/shared/http';

const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

/**
 * @typedef {'metadata' | 'openidConfiguration' | 'authorize' | 'token' | 'revoke' | 'introspect' | 'par' | 'deviceAuthorization' | 'register'} RouteHandlerName
 *   the server method (and `oauth2Handlers` key) that answers a route
 */

/**
 * @typedef {Object} Route
 * @property {'GET' | 'POST'} method
 * @property {string} [path]      fixed path (the well-known documents)
 * @property {string} [endpoint]  key of a configured endpoint, mounted at its URL path
 * @property {RouteHandlerName} handler
 * @property {(server: any, openidConfiguration: boolean | undefined) => boolean} [when]  registered only when true
 */

/** @type {Route[]} in registration order */
const ROUTES = [
  // RFC 8414 §3.1: the well-known segment goes before the issuer's path.
  { method: 'GET', path: '/.well-known/oauth-authorization-server{issuerPath}', handler: 'metadata' },
  // OIDC discovery is served only when this server is an OpenID Provider
  // (an id_token signer is configured) — a plain OAuth 2.1 AS must not
  // advertise an `openid-configuration` it can't back. OIDC Discovery §4
  // appends the well-known segment to the issuer's path.
  {
    method: 'GET',
    path: '{issuerPath}/.well-known/openid-configuration',
    handler: 'openidConfiguration',
    when: serveOpenidConfiguration,
  },
  // RFC 6749 §3.1 allows POST; OIDC Core §3.1.2.1 requires it of an OpenID Provider.
  { method: 'GET', endpoint: 'authorization', handler: 'authorize' },
  { method: 'POST', endpoint: 'authorization', handler: 'authorize' },
  { method: 'POST', endpoint: 'token', handler: 'token' },
  { method: 'POST', endpoint: 'revocation', handler: 'revoke' },
  { method: 'POST', endpoint: 'introspection', handler: 'introspect' },
  { method: 'POST', endpoint: 'par', handler: 'par' },
  // RFC 8628 — only when the server offers the device grant.
  {
    method: 'POST',
    endpoint: 'deviceAuthorization',
    handler: 'deviceAuthorization',
    when: server => server?._config?.grantTypes?.includes(DEVICE_GRANT) === true,
  },
  // Dynamic client registration (RFC 7591) — only when enabled.
  {
    method: 'POST',
    endpoint: 'registration',
    handler: 'register',
    when: server => server?._config?.registrationEnabled === true,
  },
];

/**
 * The routes to register for this server, each with its resolved path.
 *
 * @param {any} server
 * @param {boolean | undefined} openidConfiguration  the adapter option
 * @returns {{ method: 'GET' | 'POST', path: string, handler: RouteHandlerName }[]}
 */
export function serverRoutes(server, openidConfiguration) {
  const paths = endpointPaths(server);
  const prefix = issuerPath(server?._config?.issuer);
  return ROUTES.filter(({ when }) => when === undefined || when(server, openidConfiguration))
    .map(({ method, path, endpoint, handler }) => ({
      method,
      path: path === undefined ? paths[/** @type {string} */ (endpoint)] : path.replace('{issuerPath}', prefix),
      handler,
    }))
    .filter(route => route.path !== undefined);
}

/**
 * The path part of the issuer identifier, without a trailing slash: `''`
 * for `https://as.example.com`, `'/t1'` for `https://as.example.com/t1/`.
 *
 * @param {unknown} issuer
 * @returns {string}
 */
export function issuerPath(issuer) {
  if (typeof issuer !== 'string' || issuer.length === 0) {
    return '';
  }
  const path = pathOf(issuer);
  let end = path.length;
  while (end > 0 && path.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === path.length ? path : path.slice(0, end);
}

/**
 * The path portion of each configured endpoint URL, so the adapter mounts
 * exactly where the metadata says the endpoint lives.
 *
 * @param {ReturnType<import('../index.js').createServer>} server
 * @returns {Record<string, string>}
 */
export function endpointPaths(server) {
  const endpoints = server?._config?.endpoints ?? {};
  /** @type {Record<string, string>} */
  const out = {};
  for (const [key, url] of Object.entries(endpoints)) {
    // An endpoint switched off (`''` / absent) is not mounted.
    if (typeof url === 'string' && url.length > 0) {
      out[key] = pathOf(url);
    }
  }
  return out;
}

/**
 * Record that this server's adapter mounted `/.well-known/openid-configuration`,
 * so an `@exortek/oidc` provider created afterwards leaves the path to it:
 * the route then answers with the provider's document.
 *
 * @param {any} server
 * @param {boolean | undefined} openidConfiguration  the adapter option
 */
export function markOpenidConfigurationMounted(server, openidConfiguration) {
  if (isObjectConfig(server) && serveOpenidConfiguration(server, openidConfiguration)) {
    server._config.openidConfigurationMounted = true;
  }
}

/** @param {any} server @returns {boolean} */
function isObjectConfig(server) {
  return typeof server?._config === 'object' && server._config !== null;
}

/**
 * Whether to serve `/.well-known/openid-configuration`: only for an OpenID
 * Provider, and not when an `@exortek/oidc` provider has claimed the path (it
 * extends this server's document) — two routes would answer with two
 * different documents. An explicit option wins either way.
 *
 * @param {any} server
 * @param {boolean | undefined} override
 * @returns {boolean}
 */
function serveOpenidConfiguration(server, override) {
  if (typeof override === 'boolean') {
    return override;
  }
  return server?._config?.oidcEnabled === true && server._config.oidcDiscoveryClaimed !== true;
}
