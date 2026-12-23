/**
 * `@exortek/oidc/provider` — the **OpenID Provider** (OP) add-ons.
 *
 * `@exortek/oauth2`'s authorization server (`@exortek/oauth2/server`) already
 * issues an `id_token` off the `openid` scope; what it has no first-class
 * answer for is the OIDC identity surface. `createProvider` supplies exactly
 * that, to mount **beside** your `createServer`:
 *
 *   - the OpenID discovery document (`/.well-known/openid-configuration`),
 *   - the UserInfo endpoint (OIDC Core §5.3),
 *   - the published JWKS,
 *   - and an `id_token` signer (`createIdTokenSigner`) so the server and this
 *     provider sign with the same key.
 *
 * RP-Initiated Logout and Session Management add the end-session and
 * check-session handlers.
 */
import { createIdTokenSigner, verifyDpopForResource } from '@exortek/oauth2/server';
import { decode as decodeJwt } from '@exortek/jwt';
import { isArray, isNonEmptyString, isObject, isString } from '@exortek/shared/predicates';

import { assertNonEmptyString, assertObject, assertOptionalObject, invalidArgument } from '../internal/guards.js';
import { buildDiscoveryDocument } from '../internal/discovery-doc.js';
import { buildUserInfo } from '../internal/userinfo.js';
import { isRegisteredPostLogoutUri, verifyIdTokenHint } from '../internal/logout.js';
import { checkSessionIframeHtml, computeSessionState } from '../internal/session.js';
import { htmlResponse, jsonResponse, normalizeRequest, redirectResponse } from '../internal/http-io.js';

const DEFAULT_SCOPES = ['openid', 'profile', 'email'];
const DEFAULT_CLAIMS_SUPPORTED = ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce'];
const DEFAULT_HINT_MAX_AGE = '1d';

/**
 * @typedef {object} OidcProviderConfig
 * @property {string} issuer                       the OP issuer identifier (https URL).
 * @property {{ key: unknown, alg: string, kid?: string, expiresIn?: string|number }} [signing]  id_token signer. Required without `server`; with `server` it must use the algorithm the server signs id_tokens with, and when left out the server's signer is reused (then `jwks` is required).
 * @property {object[] | { keys: object[] }} [jwks]  public JWK Set to publish at `jwks_uri`.
 * @property {Record<string, string>} [endpoints]  endpoint URLs/paths to advertise (authorization + token required unless `server` supplies them).
 * @property {{ metadataDocument: () => Record<string, unknown> }} [server]  the `createServer` result from `@exortek/oauth2/server`; the discovery document extends its metadata (grant types, auth methods, response modes, endpoints) instead of restating them.
 * @property {{ supported?: string[], id_token?: string[], userinfo?: string[] }} [claims]  claim policy.
 * @property {string[]} [scopes]                    advertised scopes (default openid/profile/email).
 * @property {string[]} [authMethods]              token_endpoint_auth_methods_supported. Required without `server`.
 * @property {string[]} [grantTypes]               grant_types_supported. Required without `server`.
 * @property {{ cors?: string[], dpop?: { replayStore?: { incr: (key: string, ttlMs: number) => number | Promise<number> }, algs?: string[] }, resolve: (accessToken: string, context: { scheme: 'Bearer' | 'DPoP', req: import('../internal/http-io.js').OidcRequest }) => (Promise<UserInfoGrant | null> | UserInfoGrant | null) }} [userinfo]
 *   access-token resolver for the UserInfo endpoint; `cors` lists the exact browser origins allowed to call it from a SPA.
 *   When the resolver returns `cnf.jkt` (as introspection does for a DPoP-bound token), or the token is a JWT that carries
 *   one, the token is accepted only with the `DPoP` scheme and a valid proof for this endpoint; `dpop.replayStore` shares the proof replay check across nodes.
 * @property {{ postLogoutRedirectUris?: string[] | Record<string, string[]>, idTokenHintMaxAge?: string | number, allowUnauthenticated?: boolean, onLogout?: (ctx: { sub?: string, sid?: string, clientId?: string, idTokenHint?: string, hintVerified: boolean, req: object }) => unknown }} [logout]
 *   RP-Initiated Logout policy. `postLogoutRedirectUris` is one list for every client, or a map
 *   client_id → URIs (the client is identified by the verified hint's `aud`). `onLogout` runs after
 *   `post_logout_redirect_uri` is accepted and receives `sub` and `sid` only from a hint that verifies
 *   against the OP's keys; expired hints are accepted for `idTokenHintMaxAge` (default `'1d'`) past
 *   `exp`. A hook that throws makes the endpoint answer 500 `server_error` instead of redirecting; a
 *   hook that returns `{ response }` has that response sent instead.
 * @property {{ cookieName?: string }} [session]  enable Session Management; `cookieName` names the OP browser-state cookie.
 */

/**
 * @typedef {object} UserInfoGrant  what `userinfo.resolve` returns for an active access token
 * @property {string} sub
 * @property {string | string[]} [scope]
 * @property {Record<string, unknown>} [claims]
 * @property {{ jkt?: string }} [cnf]  the token's confirmation (RFC 9449 §6); `jkt` makes it DPoP-bound
 */

/**
 * Create an OpenID Provider add-on.
 *
 * @param {OidcProviderConfig} config
 */
export function createProvider(config) {
  assertObject(config, 'createProvider.config');
  const { issuer, signing } = config;
  if (
    config.server !== undefined &&
    (!isObject(config.server) || typeof config.server.metadataDocument !== 'function')
  ) {
    throw invalidArgument('createProvider(config): `server` must be the result of createServer().');
  }
  const serverDoc = config.server ? config.server.metadataDocument() : undefined;
  if (serverDoc && serverDoc.issuer !== issuer) {
    throw invalidArgument(
      `createProvider(config): server issuer ${JSON.stringify(serverDoc.issuer)} does not match the provider issuer ${JSON.stringify(issuer)}.`,
    );
  }
  // Values are only shape-checked below; the cast documents the expected type.
  const endpoints = /** @type {Record<string, string>} */ ({
    ...(serverDoc && {
      authorization: serverDoc.authorization_endpoint,
      token: serverDoc.token_endpoint,
      jwks: serverDoc.jwks_uri,
      revocation: serverDoc.revocation_endpoint,
      introspection: serverDoc.introspection_endpoint,
      registration: serverDoc.registration_endpoint,
    }),
    ...config.endpoints,
  });

  assertNonEmptyString(issuer, 'createProvider.config.issuer');
  // Over a server, the provider describes the id_tokens that server issues:
  // it must be an OpenID Provider, and a `signing` given here must use the
  // algorithm the server signs with. Left out, the server's signer is used.
  const serverAlgs = serverDoc?.id_token_signing_alg_values_supported;
  if (serverDoc && !(isArray(serverAlgs) && serverAlgs.length > 0)) {
    throw invalidArgument(
      'createProvider(config): `server` issues no id_token; configure oidc.idToken on createServer first.',
    );
  }
  const serverSigner = /** @type {{ _config?: { idTokenSigner?: { alg: string, sign: Function } } }} */ (
    /** @type {unknown} */ (config.server)
  )?._config?.idTokenSigner;
  if (signing === undefined && serverDoc) {
    if (!serverSigner) {
      throw invalidArgument('createProvider(config): `signing` is required when the server signer cannot be reused.');
    }
    if (normalizeJwks(config.jwks).length === 0) {
      throw invalidArgument(
        'createProvider(config): `jwks` (the public keys of the server id_token signer) is required without `signing`.',
      );
    }
  } else if (
    !isObject(signing) ||
    signing.key === undefined ||
    signing.key === null ||
    !isNonEmptyString(signing.alg)
  ) {
    throw invalidArgument('createProvider(config): `signing` must be { key, alg }.');
  } else if (isArray(serverAlgs) && !serverAlgs.includes(signing.alg)) {
    throw invalidArgument(
      `createProvider(config): signing.alg ${JSON.stringify(signing.alg)} is not the algorithm the server signs id_tokens with (${serverAlgs.join(', ')}).`,
    );
  }
  if (!isObject(endpoints) || !isNonEmptyString(endpoints.authorization) || !isNonEmptyString(endpoints.token)) {
    throw invalidArgument('createProvider(config): `endpoints` must include `authorization` and `token`.');
  }
  // Without the server's own document, what the provider advertises about
  // the token endpoint must come from the caller, not from a guess.
  if (!serverDoc) {
    for (const list of /** @type {const} */ (['grantTypes', 'authMethods'])) {
      const value = config[list];
      if (!isArray(value) || value.length === 0 || !value.every(isNonEmptyString)) {
        throw invalidArgument(
          `createProvider(config): \`${list}\` (a non-empty string list) is required without \`server\`, so discovery advertises what the authorization server accepts.`,
        );
      }
    }
  }
  assertOptionalObject(config.claims, 'createProvider.config.claims');

  assertOptionalObject(config.userinfo?.dpop, 'createProvider.config.userinfo.dpop');
  const corsOrigins = config.userinfo?.cors;
  if (corsOrigins !== undefined && !(isArray(corsOrigins) && corsOrigins.every(isNonEmptyString))) {
    throw invalidArgument('createProvider(config): `userinfo.cors` must be an array of origin strings.');
  }

  const claimsPolicy = config.claims ?? {};
  const scopes = isArray(config.scopes)
    ? config.scopes
    : isArray(serverDoc?.scopes_supported)
      ? /** @type {string[]} */ (serverDoc.scopes_supported)
      : DEFAULT_SCOPES;

  // Resolve every advertised endpoint to an absolute URL; default the two the
  // provider itself serves (userinfo + jwks) to conventional paths.
  /** @type {Record<string, string>} */
  const resolved = {
    authorization: toAbsolute(endpoints.authorization, issuer),
    token: toAbsolute(endpoints.token, issuer),
    jwks: toAbsolute(endpoints.jwks ?? '/.well-known/jwks.json', issuer),
  };
  // UserInfo is advertised only when a resolver is configured — a provider
  // that can't back the endpoint must not announce it in discovery.
  if (isObject(config.userinfo) || isNonEmptyString(endpoints.userinfo)) {
    resolved.userinfo = toAbsolute(endpoints.userinfo ?? '/userinfo', issuer);
  }
  for (const optional of ['endSession', 'checkSession', 'revocation', 'introspection', 'registration']) {
    if (isNonEmptyString(endpoints[optional])) {
      resolved[optional] = toAbsolute(endpoints[optional], issuer);
    }
  }
  // Configuring logout auto-advertises the end-session endpoint at its
  // conventional path when the caller did not pin one.
  if (isObject(config.logout) && !resolved.endSession) {
    resolved.endSession = toAbsolute('/end_session', issuer);
  }
  // Likewise for Session Management's check-session iframe.
  if (isObject(config.session) && !resolved.checkSession) {
    resolved.checkSession = toAbsolute('/check_session', issuer);
  }

  const discoveryDoc = buildDiscoveryDocument({
    issuer,
    endpoints: resolved,
    scopes,
    claimsSupported: isArray(claimsPolicy.supported)
      ? claimsPolicy.supported
      : isArray(serverDoc?.claims_supported)
        ? /** @type {string[]} */ (serverDoc.claims_supported)
        : DEFAULT_CLAIMS_SUPPORTED,
    idTokenAlgs: signing ? [signing.alg] : /** @type {string[]} */ (serverAlgs),
    authMethods: config.authMethods,
    grantTypes: config.grantTypes,
    base: serverDoc,
  });

  // One document at `/.well-known/openid-configuration`, this provider's:
  // it extends the server's. A server mounted later stands down; one mounted
  // already answers on its route with this document, and the provider's
  // adapters then leave the path to it.
  const server = /** @type {{ _config?: any }} */ (/** @type {unknown} */ (config.server));
  if (server && isObject(server._config)) {
    server._config.oidcDiscoveryClaimed = true;
    server._config.oidcDiscoveryDocument = () => discoveryDoc;
  }

  const publicJwks = normalizeJwks(config.jwks);

  const idTokenSigner = signing
    ? createIdTokenSigner({
        // `createProvider` checked `key` is present; the signer validates its shape.
        signingKey: /** @type {import('node:crypto').KeyObject | string | Uint8Array} */ (signing.key),
        alg: signing.alg,
        kid: signing.kid,
        expiresIn: signing.expiresIn,
      })
    : /** @type {NonNullable<typeof serverSigner>} */ (serverSigner);

  return {
    issuer,
    idTokenSigner,
    /** @internal whether the server's adapter already serves the discovery route (with this provider's document) */
    _discoveryServedByServer: () => server?._config?.openidConfigurationMounted === true,
    /** Whether UserInfo answers CORS (adapters then also route the preflight). */
    userinfoCors: isArray(corsOrigins) && corsOrigins.length > 0,

    /** The assembled discovery document (also served by `discoveryHandler`). */
    metadata() {
      return discoveryDoc;
    },

    /**
     * Serves `/.well-known/openid-configuration`. Cacheable.
     * @returns {(req?: object) => import('../internal/http-io.js').OidcResponse}
     */
    discoveryHandler() {
      return () => jsonResponse(200, discoveryDoc, { 'cache-control': 'public, max-age=3600' });
    },

    /**
     * Serves the published JWKS at `jwks_uri`. Cacheable.
     * @returns {(req?: object) => import('../internal/http-io.js').OidcResponse}
     */
    jwksHandler() {
      return () => jsonResponse(200, { keys: publicJwks }, { 'cache-control': 'public, max-age=3600' });
    },

    /**
     * Serves the UserInfo endpoint (OIDC Core §5.3). Requires `config.userinfo.
     * resolve` to turn a Bearer access token into `{ sub, scope, claims }`.
     * @returns {(req: object) => Promise<import('../internal/http-io.js').OidcResponse>}
     */
    userinfoHandler() {
      if (!isObject(config.userinfo) || typeof config.userinfo.resolve !== 'function') {
        throw invalidArgument('userinfoHandler(): config.userinfo.resolve must be a function.');
      }
      const resolve = config.userinfo.resolve;
      const dpop = config.userinfo.dpop ?? {};
      const endpoint = resolved.userinfo;
      const origins = isArray(corsOrigins) ? corsOrigins : [];
      return async raw => {
        const req = normalizeRequest(raw);
        const allowed = origins.includes(req.header('origin') ?? '') ? req.header('origin') : undefined;
        const res = await userinfo(req);
        return allowed ? withCors(res, allowed) : res;
      };

      /** @param {import('../internal/http-io.js').OidcRequest} req */
      async function userinfo(req) {
        if (req.method === 'OPTIONS') {
          return {
            status: 204,
            headers: {
              'access-control-allow-methods': 'GET, POST',
              'access-control-allow-headers': 'Authorization, Content-Type, DPoP',
              'access-control-max-age': '600',
              'cache-control': 'no-store',
            },
            body: '',
          };
        }
        if (req.method !== 'GET' && req.method !== 'POST') {
          return jsonResponse(
            405,
            { error: 'invalid_request', error_description: 'UserInfo accepts GET and POST' },
            { allow: 'GET, POST, OPTIONS', 'cache-control': 'no-store' },
          );
        }
        const presented = accessTokenOf(req);
        if (!presented) {
          // RFC 6750 §3.1: no error code when the request had no credentials.
          return jsonResponse(
            401,
            { error: 'invalid_request', error_description: 'a Bearer access token is required' },
            { 'www-authenticate': 'Bearer', 'cache-control': 'no-store' },
          );
        }
        let grant;
        try {
          grant = await resolve(presented.token, { scheme: presented.scheme, req });
        } catch {
          grant = null;
        }
        if (!isObject(grant) || !isNonEmptyString(grant.sub)) {
          return unauthorized('invalid_token', 'the access token is invalid or expired', presented.scheme);
        }
        // RFC 9449 §7: a DPoP-bound token is used only with the DPoP scheme and a
        // proof by its key for this request; as a Bearer token it is refused.
        const jkt = boundKeyOf(grant, presented.token);
        if (jkt !== undefined) {
          if (presented.scheme !== 'DPoP') {
            return unauthorized('invalid_token', 'the access token is DPoP-bound', 'DPoP');
          }
          try {
            await verifyDpopForResource(/** @type {string} */ (req.header('dpop')), {
              htm: req.method,
              htu: endpoint,
              accessToken: presented.token,
              cnfJkt: jkt,
              replayStore: dpop.replayStore,
              algs: dpop.algs,
            });
          } catch {
            return unauthorized('invalid_dpop_proof', 'the DPoP proof is invalid', 'DPoP');
          }
        } else if (presented.scheme === 'DPoP') {
          return unauthorized('invalid_token', 'the access token is not DPoP-bound');
        }
        const grantedScopes = toScopeArray(grant.scope);
        const body = buildUserInfo(grant.sub, grant.claims ?? {}, grantedScopes, claimsPolicy.userinfo);
        return jsonResponse(200, body, { 'cache-control': 'no-store', pragma: 'no-cache' });
      }
    },

    /**
     * Serves the RP-Initiated Logout endpoint (OIDC RP-Initiated Logout 1.0).
     * Validates `post_logout_redirect_uri` against the client's registered
     * URIs before redirecting; calls `config.logout.onLogout` (when given) to
     * clear the OP session.
     * @returns {(req: object) => Promise<import('../internal/http-io.js').OidcResponse>}
     */
    endSessionHandler() {
      const logout = isObject(config.logout) ? config.logout : {};
      const uris = logout.postLogoutRedirectUris;
      const onLogout = typeof logout.onLogout === 'function' ? logout.onLogout : undefined;
      const hintOptions = {
        issuer,
        // Published keys verify hints signed with a rotated-out key too.
        keys: publicJwks.length > 0 ? publicJwks : signing?.key,
        alg: idTokenSigner.alg,
        maxAge: logout.idTokenHintMaxAge ?? DEFAULT_HINT_MAX_AGE,
      };
      return async raw => {
        const req = normalizeRequest(raw);
        const idTokenHint = req.param('id_token_hint');
        const postLogout = req.param('post_logout_redirect_uri');
        const state = req.param('state');
        const requestedClient = req.param('client_id');
        const hint = await verifyIdTokenHint(idTokenHint, hintOptions);

        // The client is whoever the verified hint was issued to; a
        // `client_id` parameter must agree with it (RP-Initiated Logout §2).
        const audiences = hint ? (isArray(hint.aud) ? hint.aud : [hint.aud]).filter(isNonEmptyString) : [];
        if (isNonEmptyString(requestedClient) && hint && !audiences.includes(requestedClient)) {
          return jsonResponse(
            400,
            { error: 'invalid_request', error_description: 'client_id does not match the id_token_hint audience' },
            { 'cache-control': 'no-store' },
          );
        }
        const clientId = isNonEmptyString(requestedClient)
          ? requestedClient
          : audiences.length === 1
            ? audiences[0]
            : undefined;

        // The redirect target is checked first: a request that will be
        // refused must not have ended the session already.
        if (isNonEmptyString(postLogout)) {
          const registered = isArray(uris)
            ? uris
            : isObject(uris) && isNonEmptyString(clientId) && hint
              ? (uris[clientId] ?? [])
              : [];
          if (!isRegisteredPostLogoutUri(postLogout, registered)) {
            return jsonResponse(
              400,
              { error: 'invalid_request', error_description: 'post_logout_redirect_uri is not registered' },
              { 'cache-control': 'no-store' },
            );
          }
        }

        // A request without a verified hint proves nothing about whose
        // session to end, so it cannot trigger the hook (logout CSRF) unless
        // the host opts in with `logout.allowUnauthenticated`.
        if (onLogout && (hint || logout.allowUnauthenticated === true)) {
          let outcome;
          try {
            outcome = await onLogout({
              sub: hint ? hint.sub : undefined,
              sid: hint ? hint.sid : undefined,
              clientId,
              idTokenHint,
              hintVerified: Boolean(hint),
              req,
            });
          } catch {
            // The session may still be alive: never tell the user, or the
            // relying party, that the logout succeeded.
            return jsonResponse(
              500,
              { error: 'server_error', error_description: 'the session could not be ended' },
              { 'cache-control': 'no-store' },
            );
          }
          // `{ response }` takes over, e.g. a confirmation page.
          if (isObject(outcome) && isObject(outcome.response)) {
            return /** @type {import('../internal/http-io.js').OidcResponse} */ (outcome.response);
          }
        }

        if (isNonEmptyString(postLogout)) {
          const target = new URL(postLogout);
          if (isNonEmptyString(state)) {
            target.searchParams.set('state', state);
          }
          return redirectResponse(target.toString(), { 'cache-control': 'no-store' });
        }

        return jsonResponse(200, { logged_out: true }, { 'cache-control': 'no-store' });
      };
    },

    /**
     * Compute a `session_state` (OIDC Session Management §4.2) for an auth
     * response, from the client id, the RP's origin and the OP browser-state
     * value the OP set in the user's browser.
     *
     * @param {{ clientId: string, origin: string, opBrowserState: string, salt?: string }} input
     * @returns {string}
     */
    sessionState(input) {
      if (
        !isObject(input) ||
        !isNonEmptyString(input.clientId) ||
        !isNonEmptyString(input.origin) ||
        !isNonEmptyString(input.opBrowserState)
      ) {
        throw invalidArgument('sessionState(input): { clientId, origin, opBrowserState } are required.');
      }
      return computeSessionState(input);
    },

    /**
     * Serves the OP `check_session_iframe` document (OIDC Session Management
     * §4.2). Cacheable; reads the OP browser-state cookie named
     * `config.session.cookieName` (default `op_browser_state`).
     * @returns {(req?: object) => import('../internal/http-io.js').OidcResponse}
     */
    checkSessionHandler() {
      const cookieName = isObject(config.session) ? config.session.cookieName : undefined;
      const html = checkSessionIframeHtml({ cookieName });
      return () => htmlResponse(200, html, { 'cache-control': 'public, max-age=3600' });
    },
  };
}

/**
 * @param {string} value  absolute URL or a path resolved against `issuer`
 * @param {string} issuer
 * @returns {string}
 */
function toAbsolute(value, issuer) {
  if (/^https?:\/\//i.test(value)) {
    return value;
  }
  return new URL(value, issuer.endsWith('/') ? issuer : `${issuer}/`).toString();
}

// JWK members that only a private or symmetric key carries (RFC 7518 §6).
const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

/**
 * The keys to publish at `jwks_uri`: public keys only. The same config takes
 * the private `signing.key`, and a slip here would publish it to everyone.
 *
 * @param {object[] | { keys: object[] } | undefined} jwks
 * @returns {object[]}
 */
function normalizeJwks(jwks) {
  if (jwks === undefined) {
    return [];
  }
  const keys = isArray(jwks) ? jwks : isObject(jwks) && isArray(jwks.keys) ? jwks.keys : undefined;
  if (keys === undefined) {
    throw invalidArgument('createProvider(config): `jwks` must be an array of JWKs or { keys: [...] }.');
  }
  for (const key of keys) {
    if (!isObject(key)) {
      throw invalidArgument('createProvider(config): every `jwks` entry must be a JWK object.');
    }
    if (key.kty === 'oct' || PRIVATE_JWK_MEMBERS.some(member => member in key)) {
      throw invalidArgument(
        'createProvider(config): `jwks` must contain public keys only; it is published at jwks_uri.',
      );
    }
  }
  return keys;
}

/**
 * The key thumbprint a token is bound to: the resolver's `cnf.jkt`, else the
 * `cnf.jkt` the token carries itself when it is a JWT, so a resolver that
 * returns only `{ sub, scope, claims }` cannot turn a bound token into a
 * Bearer one. The token's own claim is read unverified; the resolver has
 * already accepted the token, and its signature covers that claim.
 *
 * @param {UserInfoGrant} grant
 * @param {string} token
 * @returns {string | undefined}
 */
function boundKeyOf(grant, token) {
  if (isObject(grant.cnf) && isNonEmptyString(grant.cnf.jkt)) {
    return grant.cnf.jkt;
  }
  try {
    const { payload } = decodeJwt(token);
    return isObject(payload.cnf) && isNonEmptyString(payload.cnf.jkt) ? payload.cnf.jkt : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The access token of a `Bearer` (RFC 6750) or `DPoP` (RFC 9449 §7.1)
 * Authorization header; the scheme name is case-insensitive.
 *
 * @param {import('../internal/http-io.js').OidcRequest} req
 * @returns {{ scheme: 'Bearer' | 'DPoP', token: string } | null}
 */
function accessTokenOf(req) {
  // Header only: a token in the query string (RFC 6750 §2.3) ends up in
  // access logs, browser history and Referer headers.
  const header = req.header('authorization');
  if (!isString(header)) {
    return null;
  }
  const space = header.indexOf(' ');
  const name = space < 0 ? '' : header.slice(0, space).toLowerCase();
  const token = header.slice(space + 1).trim();
  if (token.length === 0) {
    return null;
  }
  if (name === 'bearer') {
    return { scheme: 'Bearer', token };
  }
  return name === 'dpop' ? { scheme: 'DPoP', token } : null;
}

/**
 * Add CORS headers for an allowed origin; the preflight (OPTIONS) response
 * for a disallowed origin simply carries none.
 *
 * @param {import('../internal/http-io.js').OidcResponse} res
 * @param {string} origin
 */
function withCors(res, origin) {
  return {
    ...res,
    headers: {
      ...res.headers,
      'access-control-allow-origin': origin,
      // A browser client reads the challenge to tell a missing token from a bad one.
      'access-control-expose-headers': 'WWW-Authenticate',
      vary: 'Origin',
    },
  };
}

/** @param {string|string[]|undefined} scope */
function toScopeArray(scope) {
  if (isArray(scope)) {
    return scope;
  }
  if (isNonEmptyString(scope)) {
    return scope.split(/\s+/).filter(Boolean);
  }
  return [];
}

/**
 * @param {string} error
 * @param {string} description
 * @param {'Bearer' | 'DPoP'} [scheme]  the scheme of the `WWW-Authenticate` challenge
 * @returns {import('../internal/http-io.js').OidcResponse}
 */
function unauthorized(error, description, scheme = 'Bearer') {
  return jsonResponse(
    401,
    { error, error_description: description },
    {
      'www-authenticate': `${scheme} error="${error}", error_description="${description}"`,
      'cache-control': 'no-store',
    },
  );
}
