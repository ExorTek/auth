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
import { isBoolean, isFunction, isObject } from '@exortek/shared/predicates';

import { resolveServerConfig } from './config.js';
import { createMetadataHandler, buildMetadata } from './handlers/metadata.js';
import { createAuthorizeHandler } from './handlers/authorize.js';
import { createTokenHandler } from './handlers/token.js';
import { createRevokeHandler } from './handlers/revoke.js';
import { createIntrospectHandler } from './handlers/introspect.js';
import { createParHandler } from './handlers/par.js';
import { createDeviceHandler, createDeviceApproval } from './handlers/device.js';
import { createRegisterHandler } from './handlers/register.js';

export { defineClient, createClientRegistry, AUTH_METHODS } from './clients.js';
export { jwtIssuer } from './issuers/jwt.js';
export { pasetoIssuer } from './issuers/paseto.js';
export { createIdTokenSigner } from './issuers/id-token.js';
import { ServerError, ProtocolError } from './errors.js';
import { errorBehind, jsonError } from './response.js';
import { invalidArgument } from '../internal/guards.js';
export { ServerError, ProtocolError };
export { verifyDpopForResource } from './security/dpop.js';
export {
  createRedisAuthCodeStore,
  createRedisRefreshStore,
  createRedisParStore,
  createRedisDeviceStore,
  createRedisReplayStore,
  createRedisRevocationStore,
  createRedisAttemptStore,
} from './stores/redis.js';

/**
 * PKCE S256 is always required on the code grant (OAuth 2.1) — there is no
 * off-switch, so it is intentionally not a knob here.
 *
 * @typedef {Object} ServerSecurity
 * @property {string|number} [authorizationCodeTtl='1m']
 * @property {string|number} [refreshTokenTtl='30d']    lifetime of an issued refresh token
 * @property {{ required?: boolean, algs?: string[], nonce?: boolean, nonceSecret?: string | Uint8Array }} [dpop]   RFC 9449; give every node the same ≥32-byte `nonceSecret` when nonces are on behind a load balancer
 * @property {{ required?: boolean, ttl?: string|number, maxRequestBytes?: number, maxPerClient?: number }} [par]  RFC 9126. `maxRequestBytes` (default 16384) caps the stored parameters of one pushed request; `maxPerClient` (default 100) caps the requests one client may push within one `ttl`, counted in `stores.attempts`
 * @property {boolean} [requireSignedRequestObject=false]  RFC 9101 §10.5: refuse authorization requests, direct or pushed, that are not a signed request object, for every client; a client's own `requireSignedRequestObject: false` does not relax it
 * @property {boolean} [allowUntypedRequestObject=false]  accept request objects whose `typ` header is missing or `JWT` instead of `oauth-authz-req+jwt` (RFC 9101 §10.8), for client libraries that cannot set it; not recommended
 * @property {boolean} [fapi]                      FAPI 2.0 profile (bundles PAR + PKCE + DPoP/mTLS + iss)
 * @property {(req: import('./request.js').RawRequest, endpoint: string) => (boolean | { allowed: boolean, retryAfter?: number }) | Promise<boolean | { allowed: boolean, retryAfter?: number }>} [rateLimit]  gate every endpoint but metadata; return `false` / `{ allowed: false, retryAfter }` to answer 429, `true` / `{ allowed: true }` to let it through; any other value throws `INVALID_ARGUMENT`. `endpoint` is one of authorize, token, revoke, introspect, par, deviceAuthorization, register; `req.ip` is the client address the adapter saw
 * @property {{ maxEntries?: number, maxPerClient?: number }} [replay]  caps of the in-memory jti replay cache (DPoP proofs, client assertions): ids held per kind for all clients (default 100 000) and for one client (default 10 000). Past either cap the request answers 503 `temporarily_unavailable`. Not used with `stores.replay`
 * @property {(hostname: string, url: URL) => boolean} [allowJwksHost]  gate the hosts the server will fetch a client's `jwks_uri` from; return false to refuse. With dynamic registration enabled and no gate set, loopback / private / link-local hosts are refused by default, since the URI is then chosen by the registrant.
 * @property {boolean} [resolveJwksHost=false]  opt-in DNS resolution and connection pinning for client `jwks_uri` fetches: resolves all addresses before fetching, refuses if any returned address is private / loopback / link-local, and pins the HTTPS connection to a checked address while keeping TLS hostname verification on the original hostname. For open registration, still prefer an explicit `allowJwksHost` allowlist.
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
 * @property {{ signingKey?: unknown, alg?: string }} [jarm]  JARM (signed authorization responses); `signingKey` is required
 * @property {{ ttl?: string|number, interval?: number, verificationUri?: string, attemptLimit?: false | { max?: number, window?: string|number } }} [device]  RFC 8628 device grant settings
 * @property {IntrospectionConfig} [introspection]
 * @property {string[] | '*'} [authorizationDetailsTypes]  accepted RFC 9396 `authorization_details` types
 * @property {(err: unknown, info: { endpoint: string }) => void} [onError]  observe every failed request, once: `err` is the `ServerError` behind the response (`err.detail`, when set, holds the precise reason) or the unexpected error that becomes `server_error`. `endpoint` is one of authorize, token, revoke, introspect, par, deviceAuthorization, register. It cannot change the response; its return value and errors are ignored. Error messages may contain driver text
 *
 * @typedef {Object} RegistrationConfig
 * @property {string} [initialAccessToken]         bearer required to register (secure default; omit only with `open`)
 * @property {boolean} [open]                      allow unauthenticated registration (NOT recommended)
 * @property {(req: import('./request.js').ServerRequest) => boolean | Promise<boolean>} [authorize]  custom gate
 * @property {Partial<import('./clients.js').ClientConfig>} [defaults]  defaults layered under each registration
 * @property {string[]} [allowedGrants]           grant types a registrant may request (default `['authorization_code','refresh_token']`)
 * @property {string[]} [allowedAuthMethods]      token-endpoint auth methods a registrant may request (default: every non-mTLS method)
 * @property {string|number} [clientTtl]          lifetime of a dynamically registered client (duration string or ms); omit for no expiry
 *
 * @typedef {Object} OidcConfig
 * @property {import('./issuers/id-token.js').IdTokenSignerConfig | import('./issuers/id-token.js').IdTokenSigner} idToken   id_token JWS signer: `{ signingKey, alg }`, or a ready `{ alg, sign }` signer such as `createIdTokenSigner()` or an `@exortek/oidc` provider's `idTokenSigner`
 * @property {string} [userinfoEndpoint]           advertised in metadata as `userinfo_endpoint`
 * @property {string[]} [claimsSupported]          advertised as `claims_supported`
 * @property {string[]} [subjectTypes]             advertised as `subject_types_supported` (default `['public']`)
 *
 * @typedef {Object} UserAuthn
 * @property {string} subject                      resource-owner identifier → `sub`
 * @property {boolean} [consent]                   `true` once the user approved what this request asks for; required unless `ctx.skipConsent`
 * @property {number} [authTime]                   whole unix seconds of the authentication event (`auth_time`), not in the future; required when the request carried `max_age`. Any other value fails the request with `server_error`
 * @property {string} [acr]                        authentication context class reference (id_token `acr`)
 * @property {string[]} [amr]                      authentication methods references (id_token `amr`)
 * @property {string} [sid]                        session identifier (id_token `sid`)
 * @property {string[]} [scope]                   the scope the user granted, a subset of `ctx.scope` (omit = all of it)
 * @property {Array<Record<string, unknown>>} [authorizationDetails]  the RFC 9396 entries the user granted, of requested types only (omit = all of them)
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
 * @property {string} [idTokenHint]               OIDC `id_token_hint` as sent: NOT verified, a hint about the expected user only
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
 * @property {string} [registration]
 *
 * @typedef {Object} ServerStores
 * @property {import('./stores.js').AuthCodeStore} authCode
 * @property {import('./stores.js').RefreshStore} refresh
 * @property {import('./stores.js').ParStore} par
 * @property {import('./stores.js').DeviceStore} device
 * @property {import('./stores.js').AttemptStore} [attempts]  failed user_code lookups per caller key, and pushed authorization requests per client (`par:<clientId>`); give every node the same store so the PAR cap holds across them
 * @property {import('./stores.js').RevocationStore} revocation  access-token deny-list (`jti:` / `fid:` keys)
 * @property {import('./security/replay.js').ReplayStore} [replay]  IncrStore-shaped (`incr(key, ttlMs)`) — shares DPoP / client-assertion / request-object jti replay checks across nodes

 *
 * @typedef {import('./config.js').ResolvedServerConfig} ResolvedServerConfig
 */

/**
 * @typedef {Object} IntrospectionConfig
 * @property {boolean} [allowPublicClients=false]  allow public clients (`tokenEndpointAuthMethod: 'none'`) to call `/introspect`
 * @property {boolean} [allowCrossClient=false]    `@deprecated` Use per-client `introspection: 'audience' | 'any'` on `ClientConfig` instead. Overrides per-client policies and lets any authenticated client introspect every client's tokens, refresh tokens included.
 */

/**
 * @param {ServerConfig} config
 */
export function createServer(config) {
  if (!isObject(config)) {
    throw invalidArgument('createServer requires a config object');
  }
  /** @type {import('./stores.js').Sweeper[]} */
  const sweepers = [];
  try {
    return assembleServer(config, sweepers);
  } catch (err) {
    // No server is returned, so `close()` can never reach these timers.
    stopAll(sweepers);
    throw err;
  }
}

/**
 * @param {ServerConfig} config
 * @param {import('./stores.js').Sweeper[]} sweepers  collects the timers of the default stores
 */
function assembleServer(config, sweepers) {
  const resolved = resolveServerConfig(config, sweepers);
  const { onError } = config;
  if (onError !== undefined && !isFunction(onError)) {
    throw invalidArgument('createServer onError must be a function');
  }

  // Host-supplied gate in front of every endpoint except discovery metadata.
  const rateLimit = config.security?.rateLimit;
  if (rateLimit !== undefined && !isFunction(rateLimit)) {
    throw invalidArgument('security.rateLimit must be a function');
  }
  const guard = (
    /** @type {string} */ endpoint,
    /** @type {(raw: import('./request.js').RawRequest) => Promise<import('./response.js').ServerResponse>} */ handler,
  ) => {
    const limited = rateLimit === undefined ? handler : createRateLimited(rateLimit, endpoint, handler);
    return onError === undefined ? limited : createObserved(onError, endpoint, limited);
  };

  const metadata = createMetadataHandler(resolved);
  /** @type {Record<string, unknown> | undefined} */
  let cachedMetadataDocument;
  return {
    /** RFC 8414 authorization-server metadata document. */
    metadata,

    /**
     * `/.well-known/openid-configuration`: the document of the OpenID layer
     * that extends this server (an `@exortek/oidc` provider) once one exists,
     * else this server's metadata. Decided per request, so the route works
     * whichever of the two was mounted first.
     */
    openidConfiguration() {
      const document = resolved.oidcDiscoveryDocument;
      if (typeof document !== 'function') {
        return metadata();
      }
      return {
        status: 200,
        headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=3600' },
        body: JSON.stringify(document()),
      };
    },

    /** The metadata document as a plain object (the body of {@link metadata}), for layers that extend it. */
    metadataDocument() {
      // Built once (config is fixed after createServer); each caller gets its
      // own copy, since an extending layer (oidc) may modify it.
      cachedMetadataDocument ??= buildMetadata(resolved);
      return structuredClone(cachedMetadataDocument);
    },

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

    /**
     * Stop the sweep timers of the in-memory stores this server built itself.
     * Stores passed in `stores` are the caller's to close. Safe to call more
     * than once; do not serve requests afterwards, expired records are no
     * longer collected.
     */
    async close() {
      stopAll(resolved.sweepers);
    },

    /** @internal exposed for tests and the framework adapters */
    _config: resolved,
  };
}

/** @param {import('./stores.js').Sweeper[]} sweepers */
function stopAll(sweepers) {
  for (const sweeper of sweepers) {
    sweeper.stop();
  }
}

// REQUEST HOOKS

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
  return async function rateLimitedHandler(/** @type {import('./request.js').RawRequest} */ raw) {
    const verdict = await rateLimit(raw, endpoint);
    // Anything else (a forgotten `return`, a count) is a host bug: refusing to
    // guess keeps it from silently allowing every request.
    if (!isBoolean(verdict) && !(isObject(verdict) && isBoolean(verdict.allowed))) {
      throw invalidArgument(
        `security.rateLimit must return a boolean or { allowed: boolean }, got ${verdict === null ? 'null' : typeof verdict}`,
      );
    }
    const allowed = isObject(verdict) ? verdict.allowed : verdict;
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
  const report = (/** @type {unknown} */ err) => {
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
  return async function observedHandler(/** @type {import('./request.js').RawRequest} */ raw) {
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
