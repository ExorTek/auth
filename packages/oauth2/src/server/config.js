/**
 * `createServer` config resolution: validation, defaults and the per-server
 * objects (stores, replay guard, client key cache) the handlers share.
 */
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isBoolean, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';
import { createSweeper } from '@exortek/shared/sweeper';

import {
  requireIntegerAtLeast,
  requireNonEmptyString,
  invalidArgument,
  parseDuration as parseGuardedDuration,
} from '../internal/guards.js';
import { isLoopbackHost } from '../internal/redirect-uri.js';
import { resolveRegistry, AUTH_METHODS } from './clients.js';
import { assertResourceList } from './security/resource.js';
import {
  createAuthCodeStore,
  createRefreshStore,
  createParStore,
  createDeviceStore,
  createRevocationStore,
  createAttemptStore,
  isStoreShaped,
} from './stores.js';
import { KNOWN_GRANTS } from './handlers/token.js';
import { DEFAULT_ALLOWED_AUTH_METHODS as DEFAULT_REGISTRATION_AUTH_METHODS } from './handlers/register.js';
import { applyFapiProfile } from './security/fapi.js';
import { CLIENT_JWS_ALGS } from '../internal/algs.js';
import { createIdTokenSigner } from './issuers/id-token.js';
import { createClientKeyResolver, jwksHostGate } from './security/client-keys.js';
import { createDpopNonces } from './security/dpop.js';
import { digestAuthCodeStore, digestRefreshStore } from './stores-digest.js';
import { createReplayGuard, isReplayStore } from './security/replay.js';

const DEFAULT_GRANTS = ['authorization_code', 'refresh_token', 'client_credentials'];
const DEFAULT_AUTH_CODE_TTL = '1m';
const DEFAULT_PAR_TTL = '90s';
// A pushed request is held for the PAR lifetime, so both its size and the
// number one client may push in that time are bounded.
const DEFAULT_PAR_MAX_REQUEST_BYTES = 16 * 1024;
const DEFAULT_PAR_MAX_PER_CLIENT = 100;
const DEFAULT_REFRESH_TTL = '30d';
const DEFAULT_CLIENT_SWEEP_INTERVAL_MS = 60_000;

/**
 * @typedef {import('./index.js').ServerConfig} ServerConfig
 * @typedef {import('./index.js').Endpoints} Endpoints
 *
 * @typedef {Object} ResolvedServerConfig  `ServerConfig` with every default applied
 * @property {string} issuer
 * @property {Endpoints} endpoints
 * @property {string} [jwksUri]
 * @property {string[]} grantTypes
 * @property {string[]} [scopes]
 * @property {string[]} [resources]
 * @property {string[]} authMethods
 * @property {string[]} dpopAlgs
 * @property {string[]} [dpopAllowedAlgs]   enforced on DPoP proofs when `security.dpop.algs` is set
 * @property {boolean} dpopRequired
 * @property {boolean} dpopNonceRequired
 * @property {ReturnType<typeof createDpopNonces>} dpopNonces
 * @property {boolean} requirePar
 * @property {boolean} requireSignedRequestObject
 * @property {boolean} allowUntypedRequestObject
 * @property {boolean} fapi
 * @property {boolean} oidcEnabled
 * @property {boolean} [oidcDiscoveryClaimed]  set by a layer that serves the discovery document itself
 * @property {() => Record<string, unknown>} [oidcDiscoveryDocument]  set by that layer: the document the server's own openid-configuration route answers with
 * @property {boolean} [openidConfigurationMounted]  set by the adapters once they mounted the openid-configuration route
 * @property {import('./index.js').OidcConfig} [oidc]
 * @property {import('./issuers/id-token.js').IdTokenSigner} [idTokenSigner]
 * @property {import('./clients.js').ClientRegistry} registry
 * @property {ServerConfig['tokens']} tokens
 * @property {import('./index.js').ServerStores} stores
 * @property {import('./stores.js').Sweeper[]} sweepers  timers of the default stores built here; an injected store adds none
 * @property {ReturnType<typeof createReplayGuard>} replay
 * @property {ServerConfig['authenticateUser']} authenticateUser
 * @property {number} authorizationCodeTtlMs
 * @property {number} parTtlMs
 * @property {number} parMaxRequestBytes
 * @property {number} parMaxPerClient
 * @property {number} refreshTokenTtlMs
 * @property {string[] | '*'} [authorizationDetailsTypes]
 * @property {NonNullable<ServerConfig['introspection']>} introspection
 * @property {NonNullable<ServerConfig['tokenExchange']>} tokenExchange
 * @property {NonNullable<ServerConfig['jarm']>} [jarm]
 * @property {number} [deviceCodeTtlMs]
 * @property {number} [deviceInterval]
 * @property {{ max: number, windowMs: number }} [deviceAttemptLimit]
 * @property {string} [deviceVerificationUri]
 * @property {import('./index.js').RegistrationConfig} [registration]
 * @property {number} [registrationClientTtlMs]
 * @property {boolean} registrationEnabled
 * @property {ReturnType<typeof jwksHostGate>} allowJwksHost  the `jwks_uri` host gate in force
 * @property {boolean} resolveJwksHost
 * @property {ReturnType<typeof createClientKeyResolver>} clientKeys
 */

/**
 * Validate a `createServer` config and apply every default.
 *
 * @param {ServerConfig} config
 * @param {import('./stores.js').Sweeper[]} sweepers  filled as default stores are built, so the caller can
 *   stop them even when a later check throws
 * @returns {ResolvedServerConfig}
 */
export function resolveServerConfig(config, sweepers) {
  const issuer = requireNonEmptyString(config.issuer, 'issuer');
  assertHttpsIssuer(issuer);

  if (!isObject(config.tokens) || !isFunction(config.tokens.issue) || !isFunction(config.tokens.introspect)) {
    throw invalidArgument('createServer requires a tokens issuer (jwtIssuer / pasetoIssuer)');
  }
  if (!isFunction(config.authenticateUser)) {
    throw invalidArgument('createServer requires an authenticateUser(req) hook');
  }

  const registry = resolveRegistry(config.clients);
  const security = isObject(config.security) ? config.security : {};
  // At the top level it would be ignored, leaving the requirement silently off.
  if (/** @type {any} */ (config).requireSignedRequestObject !== undefined) {
    throw invalidArgument('requireSignedRequestObject belongs under security');
  }
  if (security.requireSignedRequestObject !== undefined && !isBoolean(security.requireSignedRequestObject)) {
    throw invalidArgument('security.requireSignedRequestObject must be a boolean');
  }
  if (security.allowUntypedRequestObject !== undefined && !isBoolean(security.allowUntypedRequestObject)) {
    throw invalidArgument('security.allowUntypedRequestObject must be a boolean');
  }
  if (config.grants !== undefined && !isArray(config.grants)) {
    throw invalidArgument('createServer grants must be an array of grant type names');
  }
  const grantTypes = config.grants ?? DEFAULT_GRANTS;
  for (const grant of grantTypes) {
    if (!KNOWN_GRANTS.includes(grant)) {
      throw invalidArgument(
        `createServer grants contains unknown grant ${JSON.stringify(grant)}; known: ${KNOWN_GRANTS.join(', ')}`,
      );
    }
  }
  if (config.resources !== undefined) {
    assertResourceList(config.resources, 'createServer resources');
  }
  const endpoints = resolveEndpoints(issuer, config.endpoints);

  // Shared codes or refresh tokens mean several nodes; a per-process deny-list
  // would then refuse a revoked access token or family on one node only.
  if (
    (config.stores?.authCode !== undefined || config.stores?.refresh !== undefined) &&
    config.stores?.revocation === undefined
  ) {
    throw invalidArgument(
      'stores.revocation must be shared too when stores.authCode or stores.refresh is (e.g. createRedisRevocationStore)',
    );
  }

  /** @type {<T>(create: (options: { sweepers: import('./stores.js').Sweeper[] }) => T) => () => T} */
  const owned = create => () => create({ sweepers });
  const stores = {
    // Codes and refresh tokens are stored under their digests (stores-digest.js).
    authCode: digestAuthCodeStore(
      resolveStore(config.stores?.authCode, owned(createAuthCodeStore), 'authCode', ['save', 'consume']),
    ),
    refresh: digestRefreshStore(
      resolveStore(config.stores?.refresh, owned(createRefreshStore), 'refresh', [
        'save',
        'get',
        'rotate',
        'revokeFamily',
      ]),
    ),
    par: resolveStore(config.stores?.par, owned(createParStore), 'par', ['save', 'consume']),
    device: resolveStore(config.stores?.device, owned(createDeviceStore), 'device', [
      'save',
      'getByDeviceCode',
      'getByUserCode',
      'update',
    ]),
    attempts: resolveStore(config.stores?.attempts, owned(createAttemptStore), 'attempts', ['incr', 'peek']),
    revocation: resolveStore(config.stores?.revocation, owned(createRevocationStore), 'revocation', [
      'revoke',
      'isRevoked',
    ]),
  };

  const replayStore = config.stores?.replay;
  if (replayStore !== undefined && !isReplayStore(replayStore)) {
    throw invalidArgument('stores.replay must implement incr(key, ttlMs)');
  }

  // Every switch is read with `=== true`, so a truthy non-boolean (an
  // environment variable passed through) would leave the protection off.
  for (const [name, value] of /** @type {Array<[string, unknown]>} */ ([
    ['security.fapi', security.fapi],
    ['security.par.required', security.par?.required],
    ['security.dpop.required', security.dpop?.required],
    ['security.dpop.nonce', security.dpop?.nonce],
    ['security.resolveJwksHost', security.resolveJwksHost],
  ])) {
    if (value !== undefined && !isBoolean(value)) {
      throw invalidArgument(`${name} must be a boolean`);
    }
  }
  if (
    security.dpop?.algs !== undefined &&
    !(
      isArray(security.dpop.algs) &&
      security.dpop.algs.length > 0 &&
      security.dpop.algs.every(alg => CLIENT_JWS_ALGS.has(alg))
    )
  ) {
    throw invalidArgument(`security.dpop.algs must be a non-empty array of: ${[...CLIENT_JWS_ALGS].join(', ')}`);
  }
  if (config.device?.interval !== undefined) {
    requireIntegerAtLeast(config.device.interval, 'device.interval', 0);
  }
  // FAPI 2.0 tightens several defaults at once.
  const { fapi, requirePar, dpopRequired } = applyFapiProfile(security);

  // OpenID Connect: the server is an OpenID Provider when an id_token
  // signer is configured, and a plain OAuth 2.1 AS otherwise. The signer is
  // a JWS signer independent of the access-token backend (an id_token is
  // always a JWS, whether access tokens are JWT or PASETO).
  const oidc = isObject(config.oidc) ? config.oidc : undefined;
  const idTokenSigner = isObject(oidc?.idToken) ? createIdTokenSigner(oidc.idToken) : undefined;
  // OIDC Discovery §3: `jwks_uri` is REQUIRED for an OpenID Provider.
  if (idTokenSigner !== undefined && !isNonEmptyString(config.jwksUri)) {
    throw invalidArgument(
      'an OpenID Provider (oidc.idToken) requires jwksUri: the URL where the id_token signing keys are published',
    );
  }

  // JARM signs authorization responses; without a key nothing can be signed
  // or advertised, and dropping the option silently hid the mistake.
  if (config.jarm !== undefined && (!isObject(config.jarm) || config.jarm.signingKey === undefined)) {
    throw invalidArgument('jarm requires a signingKey: the private key that signs JARM responses');
  }

  const registrationEnabled = isObject(config.registration) && isFunction(registry.register);
  const registrationClientTtlMs =
    isObject(config.registration) && config.registration.clientTtl !== undefined
      ? parseGuardedDuration(config.registration.clientTtl, 'registration.clientTtl')
      : undefined;
  // Open registration lets anyone name a client's scope ceiling; without a
  // server list to check it against, a registrant would name its own.
  if (registrationEnabled && config.registration?.open === true && !isArray(config.scopes)) {
    throw invalidArgument('registration.open requires a scopes list to check registered scopes against');
  }
  if (registrationEnabled && registrationClientTtlMs !== undefined && isFunction(registry.sweep)) {
    const clientSweeper = createSweeper(
      () => /** @type {() => void} */ (registry.sweep)(),
      DEFAULT_CLIENT_SWEEP_INTERVAL_MS,
    );
    clientSweeper.start();
    sweepers.push(clientSweeper);
  }
  const allowJwksHost = jwksHostGate({ allowJwksHost: security.allowJwksHost, registrationEnabled });

  /** @type {ResolvedServerConfig} */
  const resolved = {
    issuer,
    endpoints,
    jwksUri: config.jwksUri,
    grantTypes,
    // An OpenID Provider always accepts `openid`, as its metadata advertises,
    // even when the operator's list leaves it out.
    scopes:
      idTokenSigner !== undefined && isArray(config.scopes) && !config.scopes.includes('openid')
        ? ['openid', ...config.scopes]
        : config.scopes,
    resources: config.resources,
    authMethods: collectAuthMethods(config.clients, registrationEnabled, config.registration),
    // Advertised as accepted: the configured list, or every asymmetric alg.
    dpopAlgs: security.dpop?.algs ?? [...CLIENT_JWS_ALGS],
    // Enforced on proofs only when the operator set `security.dpop.algs`.
    dpopAllowedAlgs: isArray(security.dpop?.algs) ? security.dpop.algs : undefined,
    requirePar,
    requireSignedRequestObject: security.requireSignedRequestObject === true,
    allowUntypedRequestObject: security.allowUntypedRequestObject === true,
    // OIDC (metadata-facing): the id_token signing alg + advertised OP bits.
    oidcEnabled: idTokenSigner !== undefined,
    oidc,
    // Runtime-only fields (not part of the metadata-facing shape):
    registry,
    tokens: config.tokens,
    idTokenSigner,
    stores,
    sweepers,
    dpopRequired,
    dpopNonceRequired: security.dpop?.nonce === true,
    dpopNonces: createDpopNonces(security.dpop?.nonceSecret),
    // Per-server single-use jti guard (DPoP, client assertions, JAR).
    replay: createReplayGuard(replayStore, resolveReplayLimits(security.replay)),
    fapi,
    authenticateUser: config.authenticateUser,
    authorizationCodeTtlMs: parseDuration(security.authorizationCodeTtl ?? DEFAULT_AUTH_CODE_TTL),
    parTtlMs: parseDuration(security.par?.ttl ?? DEFAULT_PAR_TTL),
    parMaxRequestBytes: requireIntegerAtLeast(
      security.par?.maxRequestBytes ?? DEFAULT_PAR_MAX_REQUEST_BYTES,
      'security.par.maxRequestBytes',
      1,
    ),
    parMaxPerClient: requireIntegerAtLeast(
      security.par?.maxPerClient ?? DEFAULT_PAR_MAX_PER_CLIENT,
      'security.par.maxPerClient',
      1,
    ),
    refreshTokenTtlMs: parseDuration(security.refreshTokenTtl ?? DEFAULT_REFRESH_TTL),
    authorizationDetailsTypes: config.authorizationDetailsTypes,
    introspection: isObject(config.introspection) ? config.introspection : {},
    tokenExchange: isObject(config.tokenExchange) ? config.tokenExchange : {},
    // checked above: a `jarm` object always carries its signing key
    jarm: isObject(config.jarm) ? config.jarm : undefined,
    deviceCodeTtlMs: config.device?.ttl !== undefined ? parseDuration(config.device.ttl) : undefined,
    deviceInterval: config.device?.interval,
    deviceAttemptLimit: resolveAttemptLimit(config.device?.attemptLimit),
    deviceVerificationUri: config.device?.verificationUri,
    // Dynamic client registration (RFC 7591) is opt-in; enabled when a
    // `registration` config is present AND the registry can persist.
    registration: isObject(config.registration) ? config.registration : undefined,
    registrationClientTtlMs,
    registrationEnabled,
    // Per-server client JWKS resolver cache (private_key_jwt, JAR).
    allowJwksHost,
    resolveJwksHost: security.resolveJwksHost === true,
    clientKeys: createClientKeyResolver({ allowJwksHost, resolveJwksHost: security.resolveJwksHost === true }),
  };

  return resolved;
}

// HELPERS

/**
 * Use an injected store if given (validating it exposes the contract the
 * server calls), otherwise fall back to the in-memory default.
 *
 * @template T
 * @param {T | undefined} injected
 * @param {() => T} makeDefault
 * @param {string} name
 * @param {string[]} methods
 * @returns {T}
 */
function resolveStore(injected, makeDefault, name, methods) {
  if (injected === undefined) {
    return makeDefault();
  }
  if (!isStoreShaped(injected, methods)) {
    throw invalidArgument(`stores.${name} must implement ${methods.join(' / ')}`);
  }
  return injected;
}

/**
 * `device.attemptLimit`: failed user_code lookups allowed per caller key
 * within a window (RFC 8628 §5.1). On by default; `false` turns it off.
 *
 * @param {unknown} option
 * @returns {{ max: number, windowMs: number } | undefined}
 */
function resolveAttemptLimit(option) {
  if (option === false) {
    return undefined;
  }
  const o = isObject(option) ? option : {};
  const max = o.max ?? 5;
  if (!Number.isInteger(max) || max < 1) {
    throw invalidArgument('device.attemptLimit.max must be a positive integer');
  }
  return { max, windowMs: parseDuration(o.window ?? '15m') };
}

/**
 * `security.replay`: the caps of the in-memory jti replay cache.
 *
 * @param {unknown} replay
 * @returns {import('./security/replay.js').ReplayLimits}
 */
function resolveReplayLimits(replay) {
  if (replay === undefined) {
    return {};
  }
  if (!isObject(replay)) {
    throw invalidArgument('security.replay must be an object');
  }
  return {
    maxEntries: requireIntegerAtLeast(replay.maxEntries ?? 100_000, 'security.replay.maxEntries', 1),
    maxPerClient: requireIntegerAtLeast(replay.maxPerClient ?? 10_000, 'security.replay.maxPerClient', 1),
  };
}

/**
 * @param {string} issuer
 * @param {Partial<Endpoints>} [overrides]
 * @returns {Endpoints}
 */
function resolveEndpoints(issuer, overrides = {}) {
  const base = issuer.replace(/\/$/, '');
  for (const required of /** @type {const} */ (['authorization', 'token'])) {
    if (overrides[required] === '') {
      throw invalidArgument(`endpoints.${required} cannot be switched off`);
    }
  }
  // `''` switches an optional endpoint off: not advertised, not mounted.
  /** @type {(value: string | undefined, fallback: string) => string | undefined} */
  const optional = (value, fallback) => (value === '' ? undefined : (value ?? fallback));
  return {
    authorization: overrides.authorization ?? `${base}/authorize`,
    token: overrides.token ?? `${base}/token`,
    introspection: optional(overrides.introspection, `${base}/introspect`),
    revocation: optional(overrides.revocation, `${base}/revoke`),
    par: optional(overrides.par, `${base}/par`),
    deviceAuthorization: optional(overrides.deviceAuthorization, `${base}/device_authorization`),
    registration: optional(overrides.registration, `${base}/register`),
  };
}

/**
 * The token-endpoint auth methods this server advertises: the ones its
 * clients actually use. A static client list yields the methods those
 * clients registered; dynamic registration adds what a registrant may
 * request; a custom registry cannot be enumerated, so every implemented
 * method is offered.
 *
 * @param {import('./clients.js').ClientConfig[] | import('./clients.js').ClientRegistry} clients
 * @param {boolean} registrationEnabled
 * @param {{ allowedAuthMethods?: string[] } | undefined} registration
 * @returns {string[]}
 */
function collectAuthMethods(clients, registrationEnabled, registration) {
  if (!isArray(clients)) {
    return [...AUTH_METHODS];
  }
  const methods = new Set();
  for (const client of clients) {
    methods.add(
      client?.tokenEndpointAuthMethod ?? (isNonEmptyString(client?.clientSecret) ? 'client_secret_basic' : 'none'),
    );
  }
  if (registrationEnabled) {
    for (const method of isArray(registration?.allowedAuthMethods)
      ? registration.allowedAuthMethods
      : DEFAULT_REGISTRATION_AUTH_METHODS) {
      methods.add(method);
    }
  }
  // Keep the canonical order
  return AUTH_METHODS.filter(method => methods.has(method));
}

/**
 * The issuer identifier must be an `https` URL with no query or fragment
 * (RFC 8414 §2); `http://localhost` is tolerated for development, exactly
 * as the RP-side redirect_uri rule does.
 *
 * @param {string} issuer
 */
function assertHttpsIssuer(issuer) {
  let url;
  try {
    url = new URL(issuer);
  } catch {
    throw invalidArgument(`issuer ${JSON.stringify(issuer)} is not a valid URL`);
  }
  if (url.protocol !== 'https:' && !isLoopbackHost(url.hostname)) {
    throw invalidArgument('issuer must be an https URL (localhost exempt)');
  }
  if (isNonEmptyString(url.search) || isNonEmptyString(url.hash)) {
    throw invalidArgument('issuer must not contain a query or fragment');
  }
}
