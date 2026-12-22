/**
 * `createServer` — the authorization-server hub. Assembles the endpoint
 * handlers (metadata / authorize / token / revoke / introspect / PAR /
 * device) over a normalized request→response descriptor, so the same
 * server drives Fastify, Express, or a bare `node:http` listener through
 * the thin `./server/fastify` and `./server/express` adapters.
 *
 * Secure by default: PKCE S256 is required, `iss` is
 * always returned (RFC 9207), redirect URIs are exact-matched, and no
 * protection is a silent off-switch. The caller brings the client
 * registry, a token-issuer strategy, and a way to authenticate the
 * resource owner; the server brings the security.
 */
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isBoolean, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
import { requireNonEmptyString } from '../internal/guards.js';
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
import { createMetadataHandler, buildMetadata } from './handlers/metadata.js';
import { createAuthorizeHandler } from './handlers/authorize.js';
import { createTokenHandler, KNOWN_GRANTS } from './handlers/token.js';
import { createRevokeHandler } from './handlers/revoke.js';
import { createIntrospectHandler } from './handlers/introspect.js';
import { createParHandler } from './handlers/par.js';
import { createDeviceHandler, createDeviceApproval } from './handlers/device.js';
import {
  createRegisterHandler,
  DEFAULT_ALLOWED_AUTH_METHODS as DEFAULT_REGISTRATION_AUTH_METHODS,
} from './handlers/register.js';
import { applyFapiProfile } from './security/fapi.js';
import { createIdTokenSigner } from './issuers/id-token.js';
import { createClientKeyResolver } from './security/client-keys.js';
import { createDpopNonces } from './security/dpop.js';
import { digestAuthCodeStore, digestRefreshStore } from './stores-digest.js';
import { createReplayGuard, isReplayStore } from './security/replay.js';

export { defineClient, createClientRegistry, AUTH_METHODS } from './clients.js';
export { jwtIssuer } from './issuers/jwt.js';
export { pasetoIssuer } from './issuers/paseto.js';
export { createIdTokenSigner } from './issuers/id-token.js';
import { ServerError, ProtocolError } from './errors.js';
import { errorBehind, jsonError } from './response.js';
export { ServerError, ProtocolError };
export { verifyDpopForResource } from './security/dpop.js';
export {
  createRedisAuthCodeStore,
  createRedisRefreshStore,
  createRedisParStore,
  createRedisDeviceStore,
  createRedisReplayStore,
  createRedisRevocationStore,
} from './stores/redis.js';
import { isLoopbackHost } from '../internal/redirect-uri.js';

const DEFAULT_GRANTS = ['authorization_code', 'refresh_token', 'client_credentials'];
const DEFAULT_AUTH_CODE_TTL = '1m';
const DEFAULT_PAR_TTL = '90s';
const DEFAULT_REFRESH_TTL = '30d';

/**
 * PKCE S256 is always required on the code grant (OAuth 2.1) — there is no
 * off-switch, so `requirePkce` is intentionally not a knob here.
 *
 * @typedef {Object} ServerSecurity
 * @property {string|number} [authorizationCodeTtl='1m']
 * @property {string|number} [refreshTokenTtl='30d']    lifetime of an issued refresh token
 * @property {{ required?: boolean, algs?: string[], nonce?: boolean, nonceSecret?: string | Uint8Array }} [dpop]   RFC 9449; give every node the same ≥32-byte `nonceSecret` when nonces are on behind a load balancer
 * @property {{ required?: boolean, ttl?: string|number }} [par]                 RFC 9126
 * @property {boolean} [requireSignedRequestObject=false]  RFC 9101 §10.5: refuse authorization requests, direct or pushed, that are not a signed request object, for every client; a client's own `requireSignedRequestObject: false` does not relax it
 * @property {boolean} [allowUntypedRequestObject=false]  accept request objects whose `typ` header is missing or `JWT` instead of `oauth-authz-req+jwt` (RFC 9101 §10.8), for client libraries that cannot set it; not recommended
 * @property {boolean} [fapi]                      FAPI 2.0 profile (bundles PAR + PKCE + DPoP/mTLS + iss)
 * @property {(req: import('./request.js').RawRequest, endpoint: string) => (boolean | { allowed: boolean, retryAfter?: number }) | Promise<boolean | { allowed: boolean, retryAfter?: number }>} [rateLimit]  gate every endpoint but metadata; return `false` / `{ allowed: false, retryAfter }` to answer 429. `endpoint` is one of authorize, token, revoke, introspect, par, deviceAuthorization, register; `req.ip` is the client address the adapter saw
 * @property {(hostname: string, url: URL) => boolean} [allowJwksHost]  gate the hosts the server will fetch a client's `jwks_uri` from; return false to refuse. With dynamic registration enabled and no gate set, loopback / private / link-local hosts are refused by default, since the URI is then chosen by the registrant.
 *
 * @typedef {Object} ServerConfig
 * @property {string} issuer                       AS issuer identifier (https, no trailing slash)
 * @property {import('./clients.js').ClientConfig[] | import('./clients.js').ClientRegistry} clients
 * @property {{ issue: Function, introspect: Function }} tokens   an issuer strategy (jwtIssuer / pasetoIssuer)
 * @property {string} [jwksUri]                    where the AS publishes its signing JWKS (advertised only)
 * @property {(req: import('./request.js').ServerRequest, ctx: AuthenticateContext) => (UserAuthn | InteractionResult | null) | Promise<UserAuthn | InteractionResult | null>} authenticateUser
 * @property {string[]} [grants]                   allowed grant types (default code + refresh + client_credentials)
 * @property {string[]} [scopes]                   supported scopes (advertised; also the escalation ceiling)
 * @property {string[]} [resources]                RFC 8707 resource indicators clients may request, narrowed per client by `ClientConfig.resources`; without it every request carrying `resource` is `invalid_target`
 * @property {Partial<Endpoints>} [endpoints]      override the endpoint URLs advertised in metadata
 * @property {Partial<ServerStores>} [stores]      swap in Redis-backed stores
 * @property {ServerSecurity} [security]
 * @property {OidcConfig} [oidc]                   make this an OpenID Provider (issue id_token on the `openid` scope)
 * @property {RegistrationConfig} [registration]   enable RFC 7591 dynamic client registration (opt-in)
 * @property {{ audiences?: string[] }} [tokenExchange]  RFC 8693: the `resource` / `audience` values a token may be exchanged for (default: none)
 * @property {(err: unknown, info: { endpoint: string }) => void} [onError]  observe every failed request, once: `err` is the `ServerError` behind the response (`err.detail`, when set, holds the precise reason) or the unexpected error that becomes `server_error`. `endpoint` is one of authorize, token, revoke, introspect, par, deviceAuthorization, register. It cannot change the response; its return value and errors are ignored. Error messages may contain driver text
 *
 * @typedef {Object} RegistrationConfig
 * @property {string} [initialAccessToken]         bearer required to register (secure default; omit only with `open`)
 * @property {boolean} [open]                      allow unauthenticated registration (NOT recommended)
 * @property {(req: import('./request.js').ServerRequest) => boolean | Promise<boolean>} [authorize]  custom gate
 * @property {Partial<import('./clients.js').ClientConfig>} [defaults]  defaults layered under each registration
 * @property {string[]} [allowedGrants]           grant types a registrant may request (default `['authorization_code','refresh_token']`)
 * @property {string[]} [allowedAuthMethods]      token-endpoint auth methods a registrant may request (default: every non-mTLS method)
 *
 * @typedef {Object} OidcConfig
 * @property {import('./issuers/id-token.js').IdTokenSignerConfig} idToken   id_token JWS signer (signingKey + alg)
 * @property {string} [userinfoEndpoint]           advertised in metadata as `userinfo_endpoint`
 * @property {string[]} [claimsSupported]          advertised as `claims_supported`
 * @property {string[]} [subjectTypes]             advertised as `subject_types_supported` (default `['public']`)
 *
 * @typedef {Object} UserAuthn
 * @property {string} subject                      resource-owner identifier → `sub`
 * @property {boolean} [consent]                   `true` once the user approved what this request asks for; required unless `ctx.skipConsent`
 * @property {number} [authTime]                   unix seconds of the authentication event (`auth_time`); required when the request carried `max_age`
 * @property {string} [acr]                        authentication context class reference (id_token `acr`)
 * @property {string[]} [amr]                      authentication methods references (id_token `amr`)
 * @property {string} [sid]                        session identifier (id_token `sid`)
 *
 * @typedef {Object} InteractionResult
 * @property {import('./response.js').ServerResponse} response  send the user to log in / consent; the request is kept for the return trip
 *
 * @typedef {Object} AuthenticateContext
 * @property {string} clientId
 * @property {string} redirectUri                  the registered redirect URI the response goes to
 * @property {string[]} scope                      requested scope
 * @property {string[]} resource                   requested RFC 8707 resources, already allowlisted (empty when none)
 * @property {Array<Record<string, unknown>>} [authorizationDetails]  requested RFC 9396 `authorization_details`, parsed and type-checked
 * @property {boolean} skipConsent                 the result may omit `consent: true`; false when the request carries `prompt=consent`
 * @property {string[]} prompt                     OIDC `prompt` values (`openid` requests only)
 * @property {number} [maxAge]                     OIDC `max_age` in seconds; the server rejects an older `authTime`
 * @property {string[]} acrValues                  OIDC `acr_values`, in preference order
 * @property {string} [loginHint]
 * @property {string} [idTokenHint]
 * @property {string[]} uiLocales                    OIDC `ui_locales`, in preference order
 * @property {string[]} claimsLocales              OIDC `claims_locales`, in preference order
 * @property {'page' | 'popup' | 'touch' | 'wap'} [display]  OIDC `display`
 * @property {Record<string, unknown>} [claims]    OIDC `claims` request, parsed; the server does not act on it
 *
 * @typedef {Object} Endpoints
 * @property {string} authorization
 * @property {string} token
 * @property {string} [introspection]
 * @property {string} [revocation]
 * @property {string} [par]
 * @property {string} [deviceAuthorization]
 *
 * @typedef {Object} ServerStores
 * @property {ReturnType<typeof createAuthCodeStore>} authCode
 * @property {ReturnType<typeof createRefreshStore>} refresh
 * @property {ReturnType<typeof createParStore>} par
 * @property {ReturnType<typeof createDeviceStore>} device
 * @property {ReturnType<typeof createAttemptStore>} [attempts]  failed user_code lookups per caller key
 * @property {ReturnType<typeof createRevocationStore>} revocation  access-token deny-list (`jti:` / `fid:` keys)
 * @property {import('./security/replay.js').ReplayStore} [replay]  IncrStore-shaped (`incr(key, ttlMs)`) — shares DPoP / client-assertion / request-object jti replay checks across nodes
 *
 * @typedef {Object} ResolvedServerConfig
 * @property {string} issuer
 * @property {Endpoints} endpoints
 * @property {string} [jwksUri]
 * @property {string[]} grantTypes
 * @property {string[]} [scopes]
 * @property {string[]} authMethods
 * @property {string[]} [dpopAlgs]
 * @property {string[]} [dpopAllowedAlgs]   enforced on DPoP proofs when `security.dpop.algs` is set
 * @property {boolean} requirePar
 * @property {boolean} requireSignedRequestObject
 * @property {boolean} allowUntypedRequestObject
 */

/**
 * @param {ServerConfig} config
 */
export function createServer(config) {
  if (!isObject(config)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'createServer requires a config object');
  }
  const issuer = requireNonEmptyString(config.issuer, 'issuer');
  assertHttpsIssuer(issuer);

  if (!isObject(config.tokens) || !isFunction(config.tokens.issue) || !isFunction(config.tokens.introspect)) {
    throw new OAuth2Error(
      ErrorCode.INVALID_ARGUMENT,
      'createServer requires a tokens issuer (jwtIssuer / pasetoIssuer)',
    );
  }
  if (!isFunction(config.authenticateUser)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'createServer requires an authenticateUser(req) hook');
  }

  const { onError } = config;
  if (onError !== undefined && !isFunction(onError)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'createServer onError must be a function');
  }

  const registry = resolveRegistry(config.clients);
  const security = isObject(config.security) ? config.security : {};
  // At the top level it would be ignored, leaving the requirement silently off.
  if (config.requireSignedRequestObject !== undefined) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'requireSignedRequestObject belongs under security');
  }
  if (security.requireSignedRequestObject !== undefined && !isBoolean(security.requireSignedRequestObject)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'security.requireSignedRequestObject must be a boolean');
  }
  if (security.allowUntypedRequestObject !== undefined && !isBoolean(security.allowUntypedRequestObject)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'security.allowUntypedRequestObject must be a boolean');
  }
  if (config.grants !== undefined && !isArray(config.grants)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'createServer grants must be an array of grant type names');
  }
  const grantTypes = config.grants ?? DEFAULT_GRANTS;
  for (const grant of grantTypes) {
    if (!KNOWN_GRANTS.includes(grant)) {
      throw new OAuth2Error(
        ErrorCode.INVALID_ARGUMENT,
        `createServer grants contains unknown grant ${JSON.stringify(grant)}; known: ${KNOWN_GRANTS.join(', ')}`,
      );
    }
  }
  if (config.resources !== undefined) {
    assertResourceList(config.resources, 'createServer resources');
  }
  const endpoints = resolveEndpoints(issuer, config.endpoints);

  const stores = {
    // Codes and refresh tokens are stored under their digests (stores-digest.js).
    authCode: digestAuthCodeStore(
      resolveStore(config.stores?.authCode, createAuthCodeStore, 'authCode', ['save', 'consume']),
    ),
    refresh: digestRefreshStore(
      resolveStore(config.stores?.refresh, createRefreshStore, 'refresh', ['save', 'get', 'rotate', 'revokeFamily']),
    ),
    par: resolveStore(config.stores?.par, createParStore, 'par', ['save', 'consume']),
    device: resolveStore(config.stores?.device, createDeviceStore, 'device', [
      'save',
      'getByDeviceCode',
      'getByUserCode',
      'update',
    ]),
    attempts: resolveStore(config.stores?.attempts, createAttemptStore, 'attempts', ['incr', 'peek']),
    revocation: resolveStore(config.stores?.revocation, createRevocationStore, 'revocation', ['revoke', 'isRevoked']),
  };

  const replayStore = config.stores?.replay;
  if (replayStore !== undefined && !isReplayStore(replayStore)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'stores.replay must implement incr(key, ttlMs)');
  }

  // FAPI 2.0 tightens several defaults at once.
  const { fapi, requirePkce, requirePar, dpopRequired } = applyFapiProfile(security);

  // OpenID Connect: the server is an OpenID Provider when an id_token
  // signer is configured, and a plain OAuth 2.1 AS otherwise. The signer is
  // a JWS signer independent of the access-token backend (an id_token is
  // always a JWS, whether access tokens are JWT or PASETO).
  const oidc = isObject(config.oidc) ? config.oidc : undefined;
  const idTokenSigner = isObject(oidc?.idToken) ? createIdTokenSigner(oidc.idToken) : undefined;
  // OIDC Discovery §3: `jwks_uri` is REQUIRED for an OpenID Provider.
  if (idTokenSigner !== undefined && !isNonEmptyString(config.jwksUri)) {
    throw new OAuth2Error(
      ErrorCode.INVALID_ARGUMENT,
      'an OpenID Provider (oidc.idToken) requires jwksUri: the URL where the id_token signing keys are published',
    );
  }

  /** @type {ResolvedServerConfig & { registry, tokens, stores, security, requirePkce, requirePar, requireSignedRequestObject, allowUntypedRequestObject, dpopRequired, authenticateUser, authorizationCodeTtlMs, parTtlMs, fapi }} */
  const resolved = {
    issuer,
    endpoints,
    jwksUri: config.jwksUri,
    grantTypes,
    scopes: config.scopes,
    resources: config.resources,
    authMethods: collectAuthMethods(
      config.clients,
      isObject(config.registration) && isFunction(registry.register),
      config.registration,
    ),
    dpopAlgs: security.dpop?.algs ?? ['ES256', 'RS256', 'EdDSA'],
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
    security,
    requirePkce,
    dpopRequired,
    dpopNonceRequired: security.dpop?.nonce === true,
    dpopNonces: createDpopNonces(security.dpop?.nonceSecret),
    // Per-server single-use jti guard (DPoP, client assertions, JAR).
    replay: createReplayGuard(replayStore),
    fapi,
    authenticateUser: config.authenticateUser,
    authorizationCodeTtlMs: parseDuration(security.authorizationCodeTtl ?? DEFAULT_AUTH_CODE_TTL),
    parTtlMs: parseDuration(security.par?.ttl ?? DEFAULT_PAR_TTL),
    refreshTokenTtlMs: parseDuration(security.refreshTokenTtl ?? DEFAULT_REFRESH_TTL),
    authorizationDetailsTypes: config.authorizationDetailsTypes,
    introspection: isObject(config.introspection) ? config.introspection : {},
    tokenExchange: isObject(config.tokenExchange) ? config.tokenExchange : {},
    // JARM is enabled only when fully configured: without a signing key
    // `signJarmResponse` can't sign, so advertising / accepting jwt mode would
    // fail at runtime. An under-configured `jarm` is treated as absent.
    jarm: isObject(config.jarm) && config.jarm.signingKey !== undefined ? config.jarm : undefined,
    deviceCodeTtlMs: config.device?.ttl !== undefined ? parseDuration(config.device.ttl) : undefined,
    deviceInterval: config.device?.interval,
    deviceAttemptLimit: resolveAttemptLimit(config.device?.attemptLimit),
    deviceVerificationUri: config.device?.verificationUri,
    // Dynamic client registration (RFC 7591) is opt-in; enabled when a
    // `registration` config is present AND the registry can persist.
    registration: isObject(config.registration) ? config.registration : undefined,
    registrationEnabled: isObject(config.registration) && isFunction(registry.register),
    // Per-server client JWKS resolver cache (private_key_jwt, JAR).
    clientKeys: createClientKeyResolver({
      allowJwksHost: security.allowJwksHost,
      registrationEnabled: isObject(config.registration) && isFunction(registry.register),
    }),
  };

  // Host-supplied gate in front of every endpoint except discovery metadata.
  const rateLimit = security.rateLimit;
  if (rateLimit !== undefined && !isFunction(rateLimit)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'security.rateLimit must be a function');
  }
  const guard = (endpoint, handler) => {
    const limited = rateLimit === undefined ? handler : createRateLimited(rateLimit, endpoint, handler);
    return onError === undefined ? limited : createObserved(onError, endpoint, limited);
  };

  return {
    /** RFC 8414 authorization-server metadata document. */
    metadata: createMetadataHandler(resolved),

    /** The metadata document as a plain object (the body of {@link metadata}), for layers that extend it. */
    metadataDocument: () => structuredClone(buildMetadata(resolved)),

    /** Authorization endpoint (RFC 6749 §4.1.1) — code grant, PKCE-required. */
    authorize: guard('authorize', createAuthorizeHandler(resolved)),

    /** Token endpoint (RFC 6749 §3.2) — code / refresh / client_credentials grants. */
    token: guard('token', createTokenHandler(resolved)),

    /** Token revocation endpoint (RFC 7009). */
    revoke: guard('revoke', createRevokeHandler(resolved)),

    /** Token introspection endpoint (RFC 7662). */
    introspect: guard('introspect', createIntrospectHandler(resolved)),

    /** Pushed authorization request endpoint (RFC 9126). */
    par: guard('par', createParHandler(resolved)),

    /** Device authorization endpoint (RFC 8628). */
    deviceAuthorization: guard('deviceAuthorization', createDeviceHandler(resolved)),

    /** Dynamic client registration endpoint (RFC 7591) — opt-in. */
    register: guard('register', createRegisterHandler(resolved)),

    /**
     * Device-approval API for the host's verification page — look up a
     * pending request by `user_code`, then `approve({ subject })` or
     * `deny()` it (RFC 8628 §3.3).
     */
    device: createDeviceApproval(resolved),

    /** @internal exposed for tests and the framework adapters */
    _config: resolved,
  };
}

// CONFIG RESOLUTION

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
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `stores.${name} must implement ${methods.join(' / ')}`);
  }
  return injected;
}

/**
 * @param {string} issuer
 * @param {Partial<Endpoints>} [overrides]
 * @returns {Endpoints}
 */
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
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'device.attemptLimit.max must be a positive integer');
  }
  return { max, windowMs: parseDuration(o.window ?? '15m') };
}

/**
 * Gate `handler` behind the host's rate limiter. A denial is a plain
 * `429 temporarily_unavailable` JSON body (never a redirect: at the
 * authorization endpoint the redirect_uri is not yet validated). A hook
 * that throws is not swallowed.
 *
 * @param {Function} rateLimit
 * @param {string} endpoint
 * @param {(raw: import('./request.js').RawRequest) => Promise<import('./response.js').ServerResponse>} handler
 */
function createRateLimited(rateLimit, endpoint, handler) {
  return async function rateLimitedHandler(raw) {
    const verdict = await rateLimit(raw, endpoint);
    const allowed = isObject(verdict) ? verdict.allowed !== false : verdict !== false;
    if (allowed) {
      return handler(raw);
    }
    const retryAfter = isObject(verdict) ? verdict.retryAfter : undefined;
    return jsonError(
      new ServerError(ProtocolError.TEMPORARILY_UNAVAILABLE, 'too many requests', {
        status: 429,
        headers:
          Number.isFinite(retryAfter) && retryAfter >= 0 ? { 'retry-after': String(Math.ceil(retryAfter)) } : undefined,
      }),
    );
  };
}

/**
 * Report a failed request to `onError`, whether `handler` answered with an
 * error response or threw. The response and the thrown value pass through.
 *
 * @param {(err: unknown, info: { endpoint: string }) => void} onError
 * @param {string} endpoint
 * @param {(raw: import('./request.js').RawRequest) => Promise<import('./response.js').ServerResponse>} handler
 */
function createObserved(onError, endpoint, handler) {
  const report = err => {
    try {
      const result = /** @type {any} */ (onError(err, { endpoint }));
      // An async hook that rejects must not become an unhandled rejection.
      if (isFunction(result?.then)) {
        result.then(undefined, () => {});
      }
    } catch {
      // The hook observes; it never decides the outcome.
    }
  };
  return async function observedHandler(raw) {
    let response;
    try {
      response = await handler(raw);
    } catch (err) {
      report(err);
      throw err;
    }
    const failure = errorBehind(response);
    if (failure !== undefined) {
      report(failure);
    }
    return response;
  };
}

function resolveEndpoints(issuer, overrides = {}) {
  const base = issuer.replace(/\/$/, '');
  return {
    authorization: overrides.authorization ?? `${base}/authorize`,
    token: overrides.token ?? `${base}/token`,
    introspection: overrides.introspection ?? `${base}/introspect`,
    revocation: overrides.revocation ?? `${base}/revoke`,
    par: overrides.par ?? `${base}/par`,
    deviceAuthorization: overrides.deviceAuthorization ?? `${base}/device_authorization`,
    registration: overrides.registration ?? `${base}/register`,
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
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `issuer ${JSON.stringify(issuer)} is not a valid URL`);
  }
  if (url.protocol !== 'https:' && !isLoopbackHost(url.hostname)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'issuer must be an https URL (localhost exempt)');
  }
  if (isNonEmptyString(url.search) || isNonEmptyString(url.hash)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'issuer must not contain a query or fragment');
  }
}
