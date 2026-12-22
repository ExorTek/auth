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
import { createIdTokenSigner } from '@exortek/oauth2/server';
import { parseBearer } from '@exortek/shared/http';
import { isArray, isNonEmptyString, isObject } from '@exortek/shared/predicates';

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
 * @property {{ key: unknown, alg: string, kid?: string, expiresIn?: string|number }} signing  id_token signer.
 * @property {object[] | { keys: object[] }} [jwks]  public JWK Set to publish at `jwks_uri`.
 * @property {Record<string, string>} [endpoints]  endpoint URLs/paths to advertise (authorization + token required unless `server` supplies them).
 * @property {{ metadataDocument: () => Record<string, unknown> }} [server]  the `createServer` result from `@exortek/oauth2/server`; the discovery document extends its metadata (grant types, auth methods, response modes, endpoints) instead of restating them.
 * @property {{ supported?: string[], id_token?: string[], userinfo?: string[] }} [claims]  claim policy.
 * @property {string[]} [scopes]                    advertised scopes (default openid/profile/email).
 * @property {string[]} [authMethods]              token_endpoint_auth_methods_supported.
 * @property {{ cors?: string[], resolve: (accessToken: string) => (Promise<{ sub: string, scope?: string|string[], claims?: Record<string, unknown> } | null> | { sub: string, scope?: string|string[], claims?: Record<string, unknown> } | null) }} [userinfo]  access-token resolver for the UserInfo endpoint; `cors` lists the exact browser origins allowed to call it from a SPA.
 * @property {{ postLogoutRedirectUris?: string[] | Record<string, string[]>, idTokenHintMaxAge?: string | number, allowUnauthenticated?: boolean, onLogout?: (ctx: { sub?: string, clientId?: string, idTokenHint?: string, hintVerified: boolean, req: object }) => unknown }} [logout]
 *   RP-Initiated Logout policy. `postLogoutRedirectUris` is one list for every client, or a map
 *   client_id → URIs (the client is identified by the verified hint's `aud`). `onLogout` receives a
 *   `sub` only from a hint that verifies against the OP's keys; expired hints are accepted for
 *   `idTokenHintMaxAge` (default `'30d'`) past `exp`.
 * @property {{ cookieName?: string }} [session]  enable Session Management; `cookieName` names the OP browser-state cookie.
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
  if (!isObject(signing) || signing.key === undefined || signing.key === null || !isNonEmptyString(signing.alg)) {
    throw invalidArgument('createProvider(config): `signing` must be { key, alg }.');
  }
  if (!isObject(endpoints) || !isNonEmptyString(endpoints.authorization) || !isNonEmptyString(endpoints.token)) {
    throw invalidArgument('createProvider(config): `endpoints` must include `authorization` and `token`.');
  }
  assertOptionalObject(config.claims, 'createProvider.config.claims');

  const corsOrigins = config.userinfo?.cors;
  if (corsOrigins !== undefined && !(isArray(corsOrigins) && corsOrigins.every(isNonEmptyString))) {
    throw invalidArgument('createProvider(config): `userinfo.cors` must be an array of origin strings.');
  }

  const claimsPolicy = config.claims ?? {};
  const scopes = isArray(config.scopes) ? config.scopes : DEFAULT_SCOPES;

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
    claimsSupported: isArray(claimsPolicy.supported) ? claimsPolicy.supported : DEFAULT_CLAIMS_SUPPORTED,
    idTokenAlgs: [signing.alg],
    authMethods: config.authMethods,
    base: serverDoc,
  });

  // One owner for `/.well-known/openid-configuration`: this provider's
  // document extends the server's, so the server's own adapters stand down.
  const server = /** @type {{ _config?: any }} */ (/** @type {unknown} */ (config.server));
  if (server && isObject(server._config)) {
    server._config.oidcDiscoveryClaimed = true;
  }

  const publicJwks = normalizeJwks(config.jwks);

  const idTokenSigner = createIdTokenSigner({
    // `createProvider` checked `key` is present; the signer validates its shape.
    signingKey: /** @type {import('node:crypto').KeyObject | string | Uint8Array} */ (signing.key),
    alg: signing.alg,
    kid: signing.kid,
    expiresIn: signing.expiresIn,
  });

  return {
    issuer,
    idTokenSigner,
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
              'access-control-allow-headers': 'Authorization, Content-Type',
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
        const token = bearerToken(req);
        if (!token) {
          return unauthorized('invalid_request', 'a Bearer access token is required');
        }
        let resolved;
        try {
          resolved = await resolve(token);
        } catch {
          resolved = null;
        }
        if (!isObject(resolved) || !isNonEmptyString(resolved.sub)) {
          return unauthorized('invalid_token', 'the access token is invalid or expired');
        }
        const grantedScopes = toScopeArray(resolved.scope);
        const body = buildUserInfo(resolved.sub, resolved.claims ?? {}, grantedScopes, claimsPolicy.userinfo);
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
        keys: publicJwks.length > 0 ? publicJwks : signing.key,
        alg: signing.alg,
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

        // A request without a verified hint proves nothing about whose
        // session to end, so it cannot trigger the hook (logout CSRF) unless
        // the host opts in with `logout.allowUnauthenticated`.
        if (onLogout && (hint || logout.allowUnauthenticated === true)) {
          try {
            await onLogout({
              sub: hint ? hint.sub : undefined,
              clientId,
              idTokenHint,
              hintVerified: Boolean(hint),
              req,
            });
          } catch {
            // Session teardown is best-effort — never block the logout redirect.
          }
        }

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

/** @param {object[] | { keys: object[] } | undefined} jwks */
function normalizeJwks(jwks) {
  if (isArray(jwks)) {
    return jwks;
  }
  if (isObject(jwks) && isArray(jwks.keys)) {
    return jwks.keys;
  }
  return [];
}

/** @param {import('../internal/http-io.js').OidcRequest} req */
function bearerToken(req) {
  // Header only: a token in the query string (RFC 6750 §2.3) ends up in
  // access logs, browser history and Referer headers.
  return parseBearer(req.header('authorization'));
}

/**
 * Add CORS headers for an allowed origin; the preflight (OPTIONS) response
 * for a disallowed origin simply carries none.
 *
 * @param {import('../internal/http-io.js').OidcResponse} res
 * @param {string} origin
 */
function withCors(res, origin) {
  return { ...res, headers: { ...res.headers, 'access-control-allow-origin': origin, vary: 'Origin' } };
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
 * @returns {import('../internal/http-io.js').OidcResponse}
 */
function unauthorized(error, description) {
  return jsonResponse(
    401,
    { error, error_description: description },
    { 'www-authenticate': `Bearer error="${error}", error_description="${description}"`, 'cache-control': 'no-store' },
  );
}
