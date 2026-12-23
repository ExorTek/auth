/**
 * `@exortek/oidc/client` — the OpenID Connect **relying party** (SSO).
 *
 * A thin identity facade over `@exortek/oauth2`. Rather than a provider
 * preset, you point the client at an `issuer` and it discovers the
 * endpoints (`/.well-known/openid-configuration`), runs the OAuth 2.1
 * authorization-code flow with mandatory PKCE / `state` / `nonce`, and —
 * because the request always carries the `openid` scope — verifies the
 * returned `id_token` end to end (`iss` / `aud` / `nonce` / `exp`, `azp`,
 * `at_hash`, per OIDC Core §3.1.3.7) and layers UserInfo on top.
 *
 * All of that machinery already lives in `@exortek/oauth2`
 * (`defineProvider({ discover: true })` + `createOAuth`); this module is
 * the OIDC-shaped surface over it and does not reimplement discovery or
 * token verification.
 */
import { createOAuth, defineProvider, discover, mapStandardClaims } from '@exortek/oauth2';
import { parseDuration } from '@exortek/shared/duration';
import { isLoopbackHost } from '@exortek/shared/http';
import { isArray, isNonEmptyString, isNumber, isObject } from '@exortek/shared/predicates';

import { authenticationRequirementsNotMet, ErrorCode, OidcError } from '../internal/errors.js';
import { assertNonEmptyString, assertObject, assertOptionalObject, invalidArgument } from '../internal/guards.js';
import { buildEndSessionUrl } from '../internal/logout.js';

/** Map the camelCase OIDC auth-request options onto their wire names. */
const AUTH_PARAM_NAMES = {
  prompt: 'prompt',
  loginHint: 'login_hint',
  maxAge: 'max_age',
  acrValues: 'acr_values',
  uiLocales: 'ui_locales',
};

/**
 * What `handleCallback` resolves to, and what the login adapters pass to `onSuccess`.
 *
 * @typedef {object} OidcCallbackResult
 * @property {string} idToken
 * @property {Record<string, unknown>} claims  the verified `id_token` payload
 * @property {Record<string, unknown> | undefined} userinfo  the UserInfo response as received
 * @property {import('@exortek/oauth2').NormalizedUser} user
 * @property {Record<string, unknown>} tokens
 * @property {import('@exortek/oauth2').Warning[]} warnings
 */

/**
 * @typedef {object} OidcClientConfig
 * @property {string}   issuer         The OpenID Provider's issuer identifier.
 * @property {string}   clientId       This relying party's client id.
 * @property {string}   [clientSecret] Client secret for confidential clients.
 * @property {string}   redirectUri    Registered redirect URI for the callback.
 * @property {string[]} [scope]        Requested scopes; `openid` is enforced.
 * @property {string[]} [idTokenAlgs]  Signature alg allowlist for the id_token.
 * @property {string|number} [clockTolerance]  Leeway for `exp`/`nbf`/`iat` (and `auth_time` against `maxAge`).
 * @property {number}   [maxAge]       Default `max_age` (seconds) for every authorization request; enforced on `auth_time` at the callback.
 * @property {string}   [acrValues]    Default `acr_values` for every authorization request; the returned `acr` must be one of them.
 * @property {import('@exortek/jwks/remote').RemoteJWKSOptions} [jwksOptions]  Forwarded to the id_token JWKS resolver.
 * @property {string} [endSessionEndpoint]  RP-Initiated Logout endpoint; auto-discovered from OP metadata when omitted.
 * @property {typeof fetch} [fetch]          Override used only for the logout-endpoint metadata fetch (tests / proxies).
 * @property {{ set: Function, get: Function, delete: Function }} [store]  Flow-session store keyed by `state`. To complete a callback from the store (no `session`),
 *   pass the same `sessionBinding` to `authorize` and `handleCallback`.
 * @property {'post'|'basic'} [clientAuth]  Client authentication at the token endpoint (default `post`); not picked from discovery.
 * @property {boolean} [requireAtHash]      Refuse an id_token without `at_hash` when an access token was issued (default false).
 * @property {string|number} [idTokenMaxAge]  Refuse an id_token whose `iat` is older than this (default unbounded).
 * @property {{ maxAuthAge?: string|number, allowUnboundStore?: boolean, unverifiedEmail?: 'omit'|'warn'|'reject' }} [security]
 *   Forwarded to the oauth2 hub's `security`; `clockTolerance` stays a top-level option.
 */

const CONFIG_KEYS = new Set([
  'issuer',
  'clientId',
  'clientSecret',
  'redirectUri',
  'scope',
  'idTokenAlgs',
  'clockTolerance',
  'maxAge',
  'acrValues',
  'jwksOptions',
  'endSessionEndpoint',
  'fetch',
  'store',
  'clientAuth',
  'requireAtHash',
  'idTokenMaxAge',
  'security',
]);

/**
 * Create an OpenID Connect relying-party client.
 *
 * @param {OidcClientConfig} config
 */
export function createClient(config) {
  assertObject(config, 'createClient.config');
  // A misspelt option would otherwise be dropped, and the control it names
  // (requireAtHash, idTokenMaxAge, ...) silently left off.
  const unknown = Object.keys(config).filter(key => !CONFIG_KEYS.has(key));
  if (unknown.length > 0) {
    throw invalidArgument(`createClient(config): unknown option ${unknown.map(k => `\`${k}\``).join(', ')}`);
  }
  const { issuer, clientId, clientSecret, redirectUri } = config;
  assertOptionalObject(config.security, 'createClient.config.security');

  assertNonEmptyString(issuer, 'createClient.config.issuer');
  assertNonEmptyString(clientId, 'createClient.config.clientId');
  assertNonEmptyString(redirectUri, 'createClient.config.redirectUri');
  if (config.scope !== undefined && (!isArray(config.scope) || !config.scope.every(isNonEmptyString))) {
    throw invalidArgument('createClient(config): `scope` must be an array of non-empty strings.');
  }
  if (
    config.idTokenAlgs !== undefined &&
    (!isArray(config.idTokenAlgs) || !config.idTokenAlgs.every(isNonEmptyString))
  ) {
    throw invalidArgument('createClient(config): `idTokenAlgs` must be an array of non-empty strings.');
  }

  // `autoOpenidScope` (default true in defineProvider) prepends `openid`, so a
  // caller can never accidentally drop the scope that makes this OIDC.
  const providerFactory = defineProvider({
    id: 'oidc',
    kind: 'oidc',
    discover: true,
    issuer,
    idTokenAlgs: config.idTokenAlgs,
    jwksOptions: config.jwksOptions,
    clientAuth: config.clientAuth,
    requireAtHash: config.requireAtHash,
    idTokenMaxAge: config.idTokenMaxAge,
    mapUser: mapStandardClaims,
  });
  const provider = providerFactory({
    clientId,
    clientSecret,
    scope: config.scope,
    redirectUri,
  });

  // oauth2 types `baseUrl` / `callback` as required, but neither is needed when
  // the provider carries its own `redirectUri`.
  const oauth = createOAuth(
    /** @type {Parameters<typeof createOAuth>[0]} */ ({
      providers: [provider],
      store: config.store,
      security: {
        ...config.security,
        ...(config.clockTolerance === undefined ? {} : { clockTolerance: config.clockTolerance }),
      },
    }),
  );

  return {
    issuer,
    clientId,

    /**
     * Build the authorization-request URL (PKCE / `state` / `nonce` handled
     * by the oauth2 hub) with the OIDC auth-request parameters threaded in.
     *
     * @param {{ scope?: string[], prompt?: string, loginHint?: string, maxAge?: string|number, acrValues?: string, uiLocales?: string, params?: Record<string,string>, sessionBinding?: string, persist?: boolean }} [options]
     *   `sessionBinding` ties the flow to the initiating browser (e.g. a pre-login session id); never sent to the OP.
     *   `persist: false` keeps the session out of `config.store`, for a caller that carries it itself (a cookie).
     * @returns {Promise<{ url: string, session: string }>}
     */
    async authorize(options = {}) {
      /** @type {Record<string, string>} */
      const params = { ...options.params };
      const withDefaults = { maxAge: config.maxAge, acrValues: config.acrValues, ...options };
      for (const [key, wire] of Object.entries(AUTH_PARAM_NAMES)) {
        const value = /** @type {Record<string, unknown>} */ (withDefaults)[key];
        if (value !== undefined) {
          params[wire] = String(value);
        }
      }
      const { url, session } = await oauth.authorize('oidc', {
        scope: options.scope,
        sessionBinding: options.sessionBinding,
        params,
        persist: options.persist,
      });
      return { url, session };
    },

    /**
     * Complete the flow: validate the callback, exchange the code, verify the
     * `id_token`, and fetch UserInfo. `claims` is the `id_token` payload the
     * oauth2 hub verified; `userinfo` is the UserInfo response as received
     * (`undefined` when the OP has no UserInfo endpoint).
     *
     * When the request asked for `max_age` / `acr_values` (pass the same
     * values here, or set them once on the client config), the id_token must
     * show an `auth_time` within `max_age` and an `acr` from the list (OIDC
     * Core §3.1.2.1, §3.1.3.7) — otherwise the OP silently ignoring them
     * would let a stale or weaker login through.
     *
     * @param {Record<string, unknown>} query   the callback query params
     * @param {{ session?: string, sessionBinding?: string, maxAge?: number, acrValues?: string }} [options]
     *   `sessionBinding` must equal the value given to `authorize`.
     * @returns {Promise<OidcCallbackResult>}
     */
    async handleCallback(query, options = {}) {
      const { tokens, user, warnings, idTokenClaims, userinfo } = await oauth.callback('oidc', query, {
        session: options.session,
        sessionBinding: options.sessionBinding,
      });
      const idToken = /** @type {string} */ (tokens.id_token);
      const claims = /** @type {Record<string, unknown>} */ (idTokenClaims);
      assertAuthenticationRequirements(claims, {
        maxAge: options.maxAge ?? config.maxAge,
        acrValues: options.acrValues ?? config.acrValues,
        clockToleranceMs: config.clockTolerance === undefined ? 0 : parseDuration(config.clockTolerance),
      });
      return {
        idToken,
        claims,
        userinfo,
        user,
        tokens,
        warnings,
      };
    },

    /**
     * Build the RP-Initiated Logout URL (OIDC RP-Initiated Logout 1.0). The
     * issuer's `end_session_endpoint` is taken from `config.endSessionEndpoint`
     * when set, else resolved from the OP metadata.
     *
     * `idTokenHint` is recommended, not required: an app whose session has
     * outlived the id_token can still send the user to log out, and the OP
     * then asks the user to confirm. `client_id` is always sent.
     *
     * @param {{ idTokenHint?: string, postLogoutRedirectUri?: string, state?: string, logoutHint?: string, uiLocales?: string }} [params]
     * @returns {Promise<string>}
     */
    async endSessionUrl(params = {}) {
      if (!isObject(params)) {
        throw invalidArgument('endSessionUrl(params): `params` must be an object.');
      }
      if (params.idTokenHint !== undefined && !isNonEmptyString(params.idTokenHint)) {
        throw invalidArgument('endSessionUrl(params): `idTokenHint` must be a non-empty string when given.');
      }
      let endpoint = config.endSessionEndpoint;
      if (!isNonEmptyString(endpoint)) {
        endpoint = await discoverEndSessionEndpoint(issuer, config.fetch);
      }
      return buildEndSessionUrl(endpoint, {
        idTokenHint: params.idTokenHint,
        postLogoutRedirectUri: params.postLogoutRedirectUri,
        state: params.state,
        clientId,
        logoutHint: params.logoutHint,
        uiLocales: params.uiLocales,
      });
    },

    /**
     * Exchange a refresh token for fresh tokens (RFC 6749 §6). An `id_token`
     * in the answer is verified as at login, without a nonce; pass the `sub`
     * of the original login to refuse one for another user (`SUB_MISMATCH`).
     *
     * @param {string} refreshToken
     * @param {{ sub?: string }} [options]
     * @returns {Promise<Record<string, unknown>>}
     */
    refresh(refreshToken, options) {
      return oauth.refresh('oidc', refreshToken, options);
    },

    /**
     * Revoke an access or refresh token (RFC 7009).
     * @param {string} token
     * @param {string} [tokenTypeHint]
     * @returns {Promise<Record<string, unknown>>}
     */
    revoke(token, tokenTypeHint) {
      return oauth.revoke('oidc', token, tokenTypeHint);
    },
  };
}

/**
 * The OP's `end_session_endpoint`, from the same cached discovery document the
 * login flow uses.
 *
 * @param {string} issuer
 * @param {typeof fetch | undefined} fetchImpl
 * @returns {Promise<string>}
 */
async function discoverEndSessionEndpoint(issuer, fetchImpl) {
  let document;
  try {
    document = await discover(issuer, { fetchImpl });
  } catch (err) {
    throw new OidcError(
      ErrorCode.DISCOVERY_FAILED,
      `OP metadata fetch for ${issuer} failed: ${/** @type {Error} */ (err).message}`,
      {
        cause: err,
      },
    );
  }
  const endpoint = document.raw.end_session_endpoint;
  if (!isNonEmptyString(endpoint)) {
    throw invalidArgument(`endSessionUrl: issuer ${issuer} advertises no end_session_endpoint.`);
  }
  if (!isSecureUrl(endpoint)) {
    throw new OidcError(ErrorCode.DISCOVERY_FAILED, `OP metadata for ${issuer}: end_session_endpoint must be https`);
  }
  return endpoint;
}

/**
 * https, or http on a loopback host so local test servers keep working.
 *
 * @param {string} value
 */
function isSecureUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === 'https:' || (url.protocol === 'http:' && isLoopbackHost(url.hostname));
}

/**
 * @param {Record<string, unknown>} claims
 * @param {{ maxAge?: number, acrValues?: string, clockToleranceMs: number }} required
 */
function assertAuthenticationRequirements(claims, { maxAge, acrValues, clockToleranceMs }) {
  if (maxAge !== undefined) {
    const authTime = claims.auth_time;
    if (!isNumber(authTime)) {
      authenticationRequirementsNotMet('max_age was requested but the id_token has no auth_time');
    }
    const ageMs = Date.now() - authTime * 1000;
    if (ageMs > Number(maxAge) * 1000 + clockToleranceMs) {
      authenticationRequirementsNotMet(`the end user authenticated more than max_age (${maxAge}s) ago`);
    }
  }
  if (isNonEmptyString(acrValues)) {
    const allowed = acrValues.split(/\s+/).filter(Boolean);
    if (!isNonEmptyString(claims.acr) || !allowed.includes(claims.acr)) {
      authenticationRequirementsNotMet(`the id_token acr is not one of the requested acr_values (${acrValues})`);
    }
  }
}
