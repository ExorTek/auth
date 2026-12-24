/**
 * Client registry — the authorization server's record of the clients it
 * will talk to. A registry answers one question, `getClient(clientId)`,
 * returning the client's descriptor (redirect-URI allowlist, allowed
 * grants, token-endpoint auth method, secret / key material). The default
 * is an in-memory registry built from a static list; a deployment can
 * pass any object exposing `getClient` (sync or async) to back it with a
 * database.
 *
 * `defineClient` validates and freezes a descriptor at configuration
 * time — a malformed client is a setup error (`OAuth2Error`
 * `INVALID_ARGUMENT`), never a per-request wire error.
 */
import { createBoundedMap } from '@exortek/shared/bounded-map';
import { isArray, isBoolean, isFunction, isNonEmptyString, isNumber, isObject } from '@exortek/shared/predicates';

import { requireIntegerAtLeast, requireNonEmptyString, invalidArgument } from '../internal/guards.js';
import { ProtocolError, ServerError } from './errors.js';
import { isLoopbackHost } from '../internal/redirect-uri.js';
import { assertResourceList } from './security/resource.js';

/**
 * Token-endpoint client-authentication methods this server understands
 * (RFC 6749 §2.3, RFC 7523, RFC 8705). `none` is a public client
 * (RFC 6749 §2.1) — allowed only because PKCE is mandatory, so a public
 * client is still protected against code interception.
 */
const DEFAULT_MAX_DYNAMIC_CLIENTS = 10_000;
const VALIDATED_CLIENT_CACHE_SIZE = 256;

export const AUTH_METHODS = Object.freeze([
  'none',
  'client_secret_basic',
  'client_secret_post',
  'client_secret_jwt',
  'private_key_jwt',
  'tls_client_auth',
  'self_signed_tls_client_auth',
]);

const INTROSPECTION_MODES = Object.freeze(['own', 'audience', 'any']);

/**
 * @typedef {'own' | 'audience' | 'any'} ClientIntrospectionMode
 */

/**
 * @typedef {Object} ClientConfig
 * @property {string} clientId
 * @property {string} [clientSecret]                        confidential clients only
 * @property {string[]} redirectUris                        exact-match allowlist (RFC 6749 §3.1.2); https, loopback http, or a reverse-domain private-use scheme
 * @property {string[]} [grantTypes]                        default `['authorization_code','refresh_token']`
 * @property {string[]} [responseTypes]                     default `['code']`
 * @property {string} [tokenEndpointAuthMethod]             one of {@link AUTH_METHODS}
 * @property {string[]} [scope]                             scopes the client may request (omit = server default)
 * @property {string[]} [resources]                         RFC 8707 resources this client may request, narrowing the server's `resources` (omit = the server list; `[]` = none)
 * @property {boolean} [skipConsent=false]                  the hook result needs no `consent: true` for this client (trusted, first-party); always false for dynamically registered clients
 * @property {string} [jwksUri]                             for `private_key_jwt` / signed request objects
 * @property {object} [jwks]                                inline JWKS alternative to `jwksUri`
 * @property {boolean} [dpopBoundAccessTokens]              require DPoP for this client (RFC 9449 §5.2)
 * @property {boolean} [requirePushedAuthorizationRequests] require PAR (RFC 9126 §2)
 * @property {boolean} [requireSignedRequestObject]         require a signed request object (RFC 9101 §10.5); `false` does not relax a server-wide requirement
 * @property {string} [tlsClientAuthSubjectDn]              expected cert subject DN for `tls_client_auth` (RFC 8705 §2.1)
 * @property {string} [clientName]                          human-readable name, echoed by dynamic registration
 * @property {string} [certificateThumbprint]              base64url `x5t#S256` for `self_signed_tls_client_auth` (RFC 8705 §2.2)
 * @property {number} [expiresAt]                          epoch ms after which a dynamically registered client is treated as unknown and evicted
 * @property {ClientIntrospectionMode} [introspection='own'] which tokens this client may introspect: `'own'` (only its own), `'audience'` (also access tokens whose `aud` names `clientId`), or `'any'` (any access token); refresh tokens of other clients are always refused
 */

/**
 * @typedef {Readonly<ClientConfig & {
 *   grantTypes: string[], responseTypes: string[], tokenEndpointAuthMethod: string, isPublic: boolean, skipConsent: boolean, introspection: ClientIntrospectionMode
 * }>} Client
 */

const DEFAULT_GRANT_TYPES = ['authorization_code', 'refresh_token'];

/**
 * Validate + freeze a client descriptor.
 *
 * @param {ClientConfig} config
 * @returns {Client}
 */
export function defineClient(config) {
  if (!isObject(config)) {
    throw invalidArgument('defineClient requires a config object');
  }
  requireNonEmptyString(config.clientId, 'client.clientId');

  if (!isArray(config.redirectUris) || config.redirectUris.length === 0) {
    throw invalidArgument(`client ${config.clientId} must declare at least one redirectUri`);
  }
  for (const uri of config.redirectUris) {
    assertRedirectUri(uri, config.clientId);
  }

  if (config.requireSignedRequestObject !== undefined && !isBoolean(config.requireSignedRequestObject)) {
    throw invalidArgument(`client ${config.clientId}: requireSignedRequestObject must be a boolean`);
  }

  // Every flag and list is type-checked: a record in another shape (a
  // space-separated scope string, a flag stored as 1 or "true") would
  // otherwise read as "no restriction" and run with wider rights.
  const fields = /** @type {Record<string, unknown>} */ (config);
  for (const flag of ['skipConsent', 'requirePushedAuthorizationRequests', 'dpopBoundAccessTokens']) {
    if (fields[flag] !== undefined && !isBoolean(fields[flag])) {
      throw invalidArgument(`client ${config.clientId}: ${flag} must be a boolean`);
    }
  }
  for (const list of ['scope', 'grantTypes', 'responseTypes']) {
    if (fields[list] !== undefined && !isStringList(fields[list])) {
      throw invalidArgument(`client ${config.clientId}: ${list} must be an array of non-empty strings`);
    }
  }
  if (config.responseTypes !== undefined && config.responseTypes.some(type => type !== 'code')) {
    throw invalidArgument(`client ${config.clientId}: responseTypes may only contain "code"`);
  }
  if (config.jwksUri !== undefined && !isNonEmptyString(config.jwksUri)) {
    throw invalidArgument(`client ${config.clientId}: jwksUri must be a non-empty string`);
  }
  if (
    config.jwks !== undefined &&
    !(isObject(config.jwks) && isArray(config.jwks.keys) && config.jwks.keys.every(isObject))
  ) {
    throw invalidArgument(`client ${config.clientId}: jwks must be a JWK Set ({ keys: object[] })`);
  }
  if (config.resources !== undefined) {
    assertResourceList(config.resources, `client ${config.clientId}: resources`);
  }
  if (
    config.expiresAt !== undefined &&
    !(isNumber(config.expiresAt) && Number.isFinite(config.expiresAt) && config.expiresAt > 0)
  ) {
    throw invalidArgument(`client ${config.clientId}: expiresAt must be a positive epoch timestamp in ms`);
  }
  if (config.introspection !== undefined && !INTROSPECTION_MODES.includes(/** @type {any} */ (config.introspection))) {
    throw invalidArgument(`client ${config.clientId}: introspection must be one of ${INTROSPECTION_MODES.join(', ')}`);
  }

  const authMethod =
    config.tokenEndpointAuthMethod ?? (isNonEmptyString(config.clientSecret) ? 'client_secret_basic' : 'none');
  if (!AUTH_METHODS.includes(authMethod)) {
    throw invalidArgument(`client ${config.clientId}: unknown tokenEndpointAuthMethod ${JSON.stringify(authMethod)}`);
  }

  const isPublic = authMethod === 'none';
  // A confidential auth method with no key material is a silent
  // misconfiguration — fail loudly at setup.
  if (!isPublic) {
    const secretBased =
      authMethod === 'client_secret_basic' || authMethod === 'client_secret_post' || authMethod === 'client_secret_jwt';
    const keyBased = authMethod === 'private_key_jwt';
    if (secretBased && !isNonEmptyString(config.clientSecret)) {
      throw invalidArgument(`client ${config.clientId}: ${authMethod} needs a clientSecret`);
    }
    if (keyBased && !isNonEmptyString(config.jwksUri) && !isObject(config.jwks)) {
      throw invalidArgument(`client ${config.clientId}: private_key_jwt needs jwksUri or jwks`);
    }
    if (authMethod === 'tls_client_auth' && !isNonEmptyString(config.tlsClientAuthSubjectDn)) {
      throw invalidArgument(`client ${config.clientId}: tls_client_auth needs tlsClientAuthSubjectDn`);
    }
    if (authMethod === 'self_signed_tls_client_auth' && !isNonEmptyString(config.certificateThumbprint)) {
      throw invalidArgument(`client ${config.clientId}: self_signed_tls_client_auth needs certificateThumbprint`);
    }
  }

  return Object.freeze({
    ...config,
    grantTypes: config.grantTypes ?? DEFAULT_GRANT_TYPES,
    responseTypes: config.responseTypes ?? ['code'],
    tokenEndpointAuthMethod: authMethod,
    isPublic,
    skipConsent: config.skipConsent === true,
    introspection: /** @type {ClientIntrospectionMode} */ (config.introspection ?? 'own'),
  });
}

/**
 * @param {unknown} value
 * @returns {value is string[]}
 */
function isStringList(value) {
  return isArray(value) && value.every(isNonEmptyString);
}

// Two or more dot-separated DNS-style labels, e.g. com.example.app.
const REVERSE_DOMAIN = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const DENIED_SCHEME_ROOTS = new Set(['javascript', 'data', 'vbscript', 'file', 'blob', 'about']);

/**
 * A redirect URI must be absolute with no fragment (RFC 6749 §3.1.2) and use
 * a transport that cannot be intercepted (OAuth 2.1 §2.3.1 / RFC 8252):
 * `https`, `http` on a loopback host, or a reverse-domain private-use scheme
 * such as `com.example.app:/cb`. Anything else — `javascript:`, `data:`,
 * plain `http`, a fragment — is refused at definition time, so neither a
 * static client nor a dynamic registration can turn the authorize error
 * redirect into an open redirect.
 *
 * @param {unknown} uri
 * @param {string} clientId
 */
function assertRedirectUri(uri, clientId) {
  const invalid = (/** @type {string} */ reason) =>
    invalidArgument(`client ${clientId} has an invalid redirectUri: ${reason}`);
  if (!isNonEmptyString(uri)) {
    throw invalid('must be a non-empty string');
  }
  let url;
  try {
    url = new URL(uri);
  } catch {
    throw invalid(`${JSON.stringify(uri)} is not an absolute URI`);
  }
  if (uri.includes('#')) {
    throw invalid('must not contain a fragment');
  }
  const scheme = url.protocol.slice(0, -1);
  if (scheme === 'https') {
    return;
  }
  if (scheme === 'http') {
    if (isLoopbackHost(url.hostname)) {
      return;
    }
    throw invalid('http is only allowed for a loopback host');
  }
  // RFC 8252 §7.1: a private-use scheme is a reverse domain name.
  if (REVERSE_DOMAIN.test(scheme) && !DENIED_SCHEME_ROOTS.has(scheme.split('.')[0])) {
    return;
  }
  throw invalid(`scheme ${JSON.stringify(scheme)} is not allowed`);
}

/**
 * @typedef {Object} ClientRegistry
 * @property {(clientId: string) => (Client | undefined) | Promise<Client | undefined>} getClient
 * @property {(config: ClientConfig) => Client | Promise<Client>} [register]
 *   persist a dynamically registered client (RFC 7591) and return the stored record
 * @property {() => void} [sweep]
 *   evict expired dynamically registered clients
 */

/**
 * @param {Client} client
 * @param {number} now
 * @returns {boolean}
 */
function isExpiredClient(client, now) {
  return client.expiresAt !== undefined && client.expiresAt <= now;
}

/**
 * Build an in-memory registry from a static client list. Clients added by
 * dynamic registration are held in memory too, up to `maxDynamicClients`
 * (default 10 000); past it, registration answers 503
 * `temporarily_unavailable`. Use a custom registry backed by a database for
 * more, or for registrations that must survive a restart.
 *
 * @param {ClientConfig[]} clients
 * @param {{ maxDynamicClients?: number }} [options]
 * @returns {ClientRegistry}
 */
export function createClientRegistry(clients, options = {}) {
  if (!isArray(clients)) {
    throw invalidArgument('createServer requires a clients array (or a custom registry)');
  }
  const maxDynamicClients = requireIntegerAtLeast(
    options.maxDynamicClients ?? DEFAULT_MAX_DYNAMIC_CLIENTS,
    'createClientRegistry.options.maxDynamicClients',
    1,
  );
  /** @type {Map<string, Client>} */
  const staticById = new Map();
  /** @type {Map<string, Client>} */
  const dynamicById = new Map();
  for (const client of clients) {
    const defined = defineClient(client);
    if (staticById.has(defined.clientId)) {
      throw invalidArgument(`duplicate clientId ${JSON.stringify(defined.clientId)}`);
    }
    staticById.set(defined.clientId, defined);
  }
  const sweep = () => {
    const now = Date.now();
    for (const [id, client] of dynamicById) {
      if (isExpiredClient(client, now)) {
        dynamicById.delete(id);
      }
    }
  };
  return {
    getClient(clientId) {
      const staticClient = staticById.get(clientId);
      if (staticClient !== undefined) {
        return staticClient;
      }
      const dynamicClient = dynamicById.get(clientId);
      if (dynamicClient === undefined) {
        return undefined;
      }
      if (isExpiredClient(dynamicClient, Date.now())) {
        dynamicById.delete(clientId);
        return undefined;
      }
      return dynamicClient;
    },
    /**
     * Persist a newly-registered client (RFC 7591 dynamic registration).
     * Accepts a raw {@link ClientConfig} — validated + frozen through
     * {@link defineClient} — so a registration handler cannot store a
     * malformed client. Rejects a colliding `clientId`.
     *
     * @param {ClientConfig} config
     * @returns {Client}
     */
    register(config) {
      if (dynamicById.size >= maxDynamicClients) {
        sweep();
        if (dynamicById.size >= maxDynamicClients) {
          throw new ServerError(ProtocolError.TEMPORARILY_UNAVAILABLE, 'the client registry is full', { status: 503 });
        }
      }
      const defined = defineClient(config);
      if (staticById.has(defined.clientId)) {
        throw invalidArgument(`duplicate clientId ${JSON.stringify(defined.clientId)}`);
      }
      const existing = dynamicById.get(defined.clientId);
      if (existing !== undefined) {
        if (isExpiredClient(existing, Date.now())) {
          dynamicById.delete(defined.clientId);
        } else {
          throw invalidArgument(`duplicate clientId ${JSON.stringify(defined.clientId)}`);
        }
      }
      dynamicById.set(defined.clientId, defined);
      return defined;
    },
    sweep,
  };
}

/**
 * Accept either a ready registry (an object with `getClient`) or a static
 * client list and return a registry.
 *
 * @param {ClientRegistry | ClientConfig[]} clientsOrRegistry
 * @returns {ClientRegistry}
 */
export function resolveRegistry(clientsOrRegistry) {
  if (
    isObject(clientsOrRegistry) &&
    typeof (/** @type {ClientRegistry} */ (clientsOrRegistry).getClient) === 'function'
  ) {
    return validatingRegistry(/** @type {ClientRegistry} */ (clientsOrRegistry));
  }
  return createClientRegistry(/** @type {ClientConfig[]} */ (clientsOrRegistry));
}

/**
 * @param {object} record
 * @returns {string | undefined}
 */
function fingerprintRecord(record) {
  try {
    return JSON.stringify(record);
  } catch {
    return undefined;
  }
}

/**
 * Wrap a custom (database-backed) registry so every record it returns goes
 * through {@link defineClient} — the same redirect-URI, auth-method and
 * key-material checks a static client gets. `isPublic` is re-derived from
 * `tokenEndpointAuthMethod` instead of trusted from the record. A malformed
 * record is `invalid_client`, never a half-valid client.
 *
 * Validated clients are cached per registry so repeated lookups of an
 * unchanged record do not re-run `defineClient`: a bounded LRU keyed by
 * `clientId` hits when the record's `JSON.stringify` fingerprint matches, so
 * a record updated in place or replaced is validated again at once. Expiry (`expiresAt`) is still checked on
 * every lookup, and invalid records are never cached.
 *
 * @param {ClientRegistry} inner
 * @returns {ClientRegistry}
 */
function validatingRegistry(inner) {
  const byId = createBoundedMap(
    {
      name: 'validatingRegistry',
      maxKeys: VALIDATED_CLIENT_CACHE_SIZE,
      /** @param {{ fingerprint: string, client: Client }} entry */
      isExpired: (entry, now) => isExpiredClient(entry.client, now),
      isProtected: () => false,
    },
    invalidArgument,
  );

  /** @type {ClientRegistry} */
  const registry = {
    async getClient(clientId) {
      const record = await inner.getClient(clientId);
      if (!isObject(record)) {
        byId.delete(clientId);
        return undefined;
      }
      const now = Date.now();
      /** @type {Client} */
      let defined;
      {
        const fingerprint = fingerprintRecord(record);
        const cached = fingerprint !== undefined ? byId.get(clientId) : undefined;
        if (cached !== undefined && cached.fingerprint === fingerprint) {
          byId.delete(clientId);
          byId.set(clientId, cached);
          defined = cached.client;
        } else {
          try {
            defined = defineClient(record);
          } catch (cause) {
            byId.delete(clientId);
            throw new ServerError(ProtocolError.INVALID_CLIENT, 'the client record is invalid', { cause });
          }
          byId.delete(clientId);
          if (fingerprint !== undefined && !isExpiredClient(defined, now)) {
            byId.set(clientId, { fingerprint, client: defined });
          }
        }
      }
      if (isExpiredClient(defined, now)) {
        byId.delete(clientId);
        return undefined;
      }
      return defined;
    },
  };
  // Called on the registry itself, so a class with private fields (or one
  // that assigns `this.x`) works as written.
  if (typeof inner.register === 'function') {
    registry.register = config => /** @type {Required<ClientRegistry>} */ (inner).register(config);
  }
  if (isFunction(inner.sweep)) {
    registry.sweep = () => {
      byId.sweep();
      return /** @type {Required<ClientRegistry>} */ (inner).sweep();
    };
  }
  return registry;
}
