/**
 * `defineProvider` — the shared descriptor factory every provider preset
 * returns, plus the flow/security engine all providers run through.
 *
 * A preset is thin config: endpoints, capability flags, and a `mapUser`
 * projection. The two engine methods here — {@link buildAuthorization}
 * and {@link handleCallback} — own every cross-cutting security control,
 * enforced by default with no off-switch. Which controls apply is
 * derived from the provider `kind` (`oidc` vs `oauth2`), never applied
 * blindly.
 */
import { timingSafeEqualString } from '@exortek/shared/timing-safe';
import { isArray, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
import { createPkcePair } from '../internal/pkce.js';
import { randomState, randomNonce } from '../internal/state.js';
import { postForm, getJson } from '../internal/http.js';
import { discover } from '../internal/discovery.js';
import { createJwksResolver, verifyIdToken, DEFAULT_ID_TOKEN_ALGS } from '../internal/id-token.js';

/**
 * Non-fatal, degraded-but-not-blocked conditions. Surfaced in
 * `warnings[]` so the caller can react without the flow hard-failing.
 */
export const WarningCode = Object.freeze({
  PKCE_UNSUPPORTED: 'PKCE_UNSUPPORTED',
  SCOPE_NARROWED: 'SCOPE_NARROWED',
  EMAIL_UNVERIFIED: 'EMAIL_UNVERIFIED',
});

/** Sent where a provider's API refuses requests without a `User-Agent`. */
export const USER_AGENT = 'exortek-oauth2';

/** Scopes the standard OIDC presets ask for by default. */
export const OIDC_DEFAULT_SCOPES = /** @type {string[]} */ (Object.freeze(['openid', 'email', 'profile']));

/**
 * The `mapUser` for a provider that returns the registered OIDC claims
 * (OIDC Core §5.1) under their own names.
 *
 * @param {Record<string, unknown>} raw
 * @returns {NormalizedUserFields}
 */
export function mapStandardClaims(raw) {
  return {
    sub: /** @type {string} */ (raw.sub),
    email: /** @type {string | undefined} */ (raw.email),
    emailVerified: /** @type {boolean | undefined} */ (raw.email_verified),
    name: /** @type {string | undefined} */ (raw.name),
    picture: /** @type {string | undefined} */ (raw.picture),
  };
}

/**
 * Define a provider. Returns a factory that a consumer calls with their
 * per-app credentials; the result is passed to `createOAuth`.
 *
 * A preset whose definition depends on a per-app value (a tenant, an API
 * version) passes a function instead; it gets the app options and is checked
 * on each call.
 *
 * @param {ProviderDefinition | ((appOptions: any) => ProviderDefinition)} def
 * @returns {(appOptions: ProviderAppOptions & Record<string, any>) => ResolvedProvider}
 *
 * @typedef {Object} ProviderDefinition
 * @property {string} id                        default provider key (`'google'`)
 * @property {'oidc'|'oauth2'} kind
 * @property {string} [authorizationEndpoint]
 * @property {string} [tokenEndpoint]
 * @property {string} [userinfoEndpoint]
 * @property {string} [jwksUri]
 * @property {string} [revocationEndpoint]
 * @property {string | ((claimed: string) => boolean)} [issuer]   OIDC issuer — exact string, or a validator (multi-tenant)
 * @property {string} [expectedIssuer]          overrides `issuer` for the RFC 9207 `iss` param
 * @property {boolean} [requireIssParam]        require the RFC 9207 `iss` response param (a provider known to send it)
 * @property {string} [emailEndpoint]           secondary email fetch (github)
 * @property {boolean} [discover]               resolve endpoints from `issuer` discovery
 * @property {boolean} [supportsPkce]           default true
 * @property {string[]} [defaultScopes]
 * @property {boolean} [autoOpenidScope]        prepend `openid` for OIDC (default true; Apple sets false)
 * @property {string[]} [idTokenAlgs]
 * @property {boolean} [requireAtHash]          refuse an id_token without `at_hash` when an access token was issued (default false)
 * @property {string|number} [idTokenMaxAge]    refuse an id_token whose `iat` is older than this (default unbounded)
 * @property {import('@exortek/jwks').RemoteJWKSOptions} [jwksOptions]  forwarded to the JWKS resolver
 * @property {'post'|'basic'} [clientAuth]                   client authentication at the token endpoint (default `post`)
 * @property {Record<string,string>} [authorizationParams]  extra static auth-request params
 * @property {Record<string,string>} [tokenHeaders]         extra headers on the token/refresh/revoke calls
 * @property {Record<string,string>} [userinfoHeaders]      extra headers on the userinfo/email calls (falls back to tokenHeaders)
 * @property {(raw: Record<string, unknown>, claims?: Record<string, unknown>) => NormalizedUserFields} [mapUser]
 *   required for `oauth2`; `oidc` defaults to {@link mapStandardClaims}
 * @property {(query: Record<string, unknown>) => Partial<NormalizedUserFields>} [mapCallbackParams]
 *   profile fields a provider sends on the callback itself (Apple's first-login `user`). Unsigned, so
 *   they only fill fields `mapUser` left empty.
 *
 * @typedef {Object} ProviderAppOptions
 * @property {string} clientId
 * @property {string} [clientSecret]
 * @property {string[]} [scope]
 * @property {string} [redirectUri]
 * @property {string} [id]
 *
 * @typedef {Object} NormalizedUserFields
 * @property {string} sub
 * @property {string} [email]
 * @property {boolean} [emailVerified]
 * @property {string} [name]
 * @property {string} [picture]
 */
export function defineProvider(def) {
  const fixed = isFunction(def) ? undefined : checkDefinition(def);

  return function createProvider(appOptions = {}) {
    const resolved = fixed ?? checkDefinition(/** @type {Function} */ (def)(appOptions));
    if (!isNonEmptyString(appOptions.clientId)) {
      throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `provider ${resolved.id} requires a clientId`);
    }
    return {
      __oauth2Provider: true,
      id: isNonEmptyString(appOptions.id) ? appOptions.id : resolved.id,
      kind: resolved.kind,
      def: resolved,
      clientId: appOptions.clientId,
      clientSecret: appOptions.clientSecret,
      /** @type {(() => Promise<string>) | null}  set by presets that mint the secret (Apple) */
      clientSecretProvider: null,
      scope: isArray(appOptions.scope) ? appOptions.scope : undefined,
      redirectUriOverride: appOptions.redirectUri,
      /** @type {ResolvedEndpoints | null} */
      _endpoints: null,
      /** @type {ReturnType<typeof createJwksResolver> | null} */
      _jwks: null,
    };
  };
}

/**
 * @param {ProviderDefinition} def
 * @returns {ProviderDefinition & { mapUser: NonNullable<ProviderDefinition['mapUser']> }}
 */
function checkDefinition(def) {
  if (!isObject(def) || !isNonEmptyString(def.id) || (def.kind !== 'oidc' && def.kind !== 'oauth2')) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'defineProvider requires an { id, kind } definition');
  }
  const mapUser = def.mapUser ?? (def.kind === 'oidc' ? mapStandardClaims : undefined);
  if (!isFunction(mapUser)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `provider ${def.id} must supply a mapUser function`);
  }
  // An OIDC provider's id_token is verified against its issuer; with none
  // configured the `iss` check would silently be skipped.
  if (def.kind === 'oidc' && !isNonEmptyString(def.issuer) && !isFunction(def.issuer)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `OIDC provider ${def.id} requires an issuer`);
  }
  return { ...def, mapUser };
}

/**
 * @typedef {Object} ResolvedEndpoints
 * @property {string} authorizationEndpoint
 * @property {string} tokenEndpoint
 * @property {string} [userinfoEndpoint]
 * @property {string} [jwksUri]
 * @property {string} [revocationEndpoint]
 * @property {string} [issuer]
 * @property {boolean} [issParameterSupported]   the AS returns the RFC 9207 `iss` on the authz response
 */

/**
 * Resolve (and cache on the provider) the endpoint set — from discovery
 * when `def.discover`, otherwise from the static preset. Explicit preset
 * endpoints always win over discovered ones.
 *
 * @param {ResolvedProvider} provider
 * @returns {Promise<ResolvedEndpoints>}
 */
export async function resolveEndpoints(provider) {
  if (provider._endpoints) {
    return provider._endpoints;
  }
  const { def } = provider;

  /** @type {ResolvedEndpoints} */
  let ep;
  if (def.discover) {
    if (!isNonEmptyString(def.issuer)) {
      throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `provider ${provider.id} sets discover but has no issuer`);
    }
    const d = await discover(def.issuer);
    ep = {
      authorizationEndpoint: def.authorizationEndpoint ?? d.authorizationEndpoint,
      tokenEndpoint: def.tokenEndpoint ?? d.tokenEndpoint,
      userinfoEndpoint: def.userinfoEndpoint ?? d.userinfoEndpoint,
      jwksUri: def.jwksUri ?? d.jwksUri,
      revocationEndpoint: def.revocationEndpoint ?? d.revocationEndpoint,
      issuer: def.issuer,
      // The AS told us (via discovery) whether it returns the RFC 9207 `iss`.
      issParameterSupported: def.requireIssParam === true || d.issParameterSupported === true,
    };
  } else {
    if (!isNonEmptyString(def.authorizationEndpoint) || !isNonEmptyString(def.tokenEndpoint)) {
      throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `provider ${provider.id} is missing its endpoints`);
    }
    ep = {
      authorizationEndpoint: def.authorizationEndpoint,
      tokenEndpoint: def.tokenEndpoint,
      userinfoEndpoint: def.userinfoEndpoint,
      jwksUri: def.jwksUri,
      revocationEndpoint: def.revocationEndpoint,
      issuer: def.issuer,
      // A hardcoded preset opts in when it is known to return RFC 9207 `iss`.
      issParameterSupported: def.requireIssParam === true,
    };
  }

  provider._endpoints = ep;
  return ep;
}

const RESERVED_AUTHORIZATION_PARAMS = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'state',
  'nonce',
  'scope',
  'code_challenge',
  'code_challenge_method',
]);

/**
 * Build the authorization-request URL and the flow session.
 *
 * @param {ResolvedProvider} provider
 * @param {{ redirectUri: string, scope?: string[], sessionBinding?: string, params?: Record<string,string>, jwksOptions?: object }} opts
 * @returns {Promise<{ url: string, session: import('../internal/session.js').FlowSession, warnings: Warning[] }>}
 */
export async function buildAuthorization(provider, opts) {
  const ep = await resolveEndpoints(provider);
  /** @type {Warning[]} */
  const warnings = [];

  const state = randomState();
  const requestedScope = resolveScopes(provider, opts.scope);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: provider.clientId,
    redirect_uri: opts.redirectUri,
    state,
    scope: requestedScope.join(' '),
  });

  /** @type {import('../internal/session.js').FlowSession} */
  const session = { provider: provider.id, state, createdAt: Date.now(), requestedScope };

  // PKCE S256 always, unless the provider genuinely rejects
  // it, in which case we degrade loudly.
  if (provider.def.supportsPkce === false) {
    warnings.push(
      warn(WarningCode.PKCE_UNSUPPORTED, `${provider.id} does not support PKCE; relying on state + exact redirect_uri`),
    );
  } else {
    const pkce = createPkcePair();
    params.set('code_challenge', pkce.codeChallenge);
    params.set('code_challenge_method', pkce.codeChallengeMethod);
    session.codeVerifier = pkce.codeVerifier;
  }

  // OIDC replay nonce.
  if (provider.kind === 'oidc') {
    const nonce = randomNonce();
    params.set('nonce', nonce);
    session.nonce = nonce;
  }

  // bind to the initiating user's session when supplied.
  if (isNonEmptyString(opts.sessionBinding)) {
    session.sessionBinding = opts.sessionBinding;
  }

  for (const [k, v] of Object.entries(provider.def.authorizationParams ?? {})) {
    params.set(k, v);
  }
  for (const [k, v] of Object.entries(opts.params ?? {})) {
    if (RESERVED_AUTHORIZATION_PARAMS.has(k)) {
      // These carry the flow's security bindings — overriding `state`,
      // `nonce`, `redirect_uri` or the PKCE challenge from caller input
      // would silently detach the request from the session that checks it.
      throw new OAuth2Error(
        ErrorCode.INVALID_ARGUMENT,
        `authorize params must not set ${JSON.stringify(k)}; it is managed by the flow`,
      );
    }
    params.set(k, v);
  }

  return { url: `${ep.authorizationEndpoint}?${params.toString()}`, session, warnings };
}

/**
 * Validate the callback, exchange the code, verify the id_token (OIDC),
 * resolve and normalize the user.
 *
 * @param {ResolvedProvider} provider
 * @param {{
 *   redirectUri: string,
 *   query: Record<string, unknown>,
 *   session: import('../internal/session.js').FlowSession,
 *   sessionBinding?: string,
 *   clockTolerance?: string|number,
 *   unverifiedEmail?: 'omit'|'warn'|'reject',
 * }} opts
 * @returns {Promise<{
 *   tokens: Record<string, unknown>,
 *   user: NormalizedUser,
 *   warnings: Warning[],
 *   idTokenClaims: Record<string, unknown> | undefined,
 *   userinfo: Record<string, unknown> | undefined,
 * }>}  `idTokenClaims` is the verified id_token payload (OIDC only); `userinfo`
 *   is the userinfo endpoint response as received, when it was called.
 */
export async function handleCallback(provider, opts) {
  const { query, session, redirectUri } = opts;
  /** @type {Warning[]} */
  const warnings = [];

  if (!isObject(session) || !isNonEmptyString(session.state)) {
    throw new OAuth2Error(ErrorCode.MISSING_STATE, 'callback has no flow session to validate against');
  }

  // COAT — the session must belong to the provider whose
  // callback this is.
  if (session.provider !== provider.id) {
    throw new OAuth2Error(
      ErrorCode.CONTEXT_MISMATCH,
      `flow session was started for ${session.provider}, not ${provider.id}`,
    );
  }

  // CSRF: state generated and verified, constant-time.
  if (!isNonEmptyString(query.state) || !timingSafeEqualString(query.state, session.state)) {
    throw new OAuth2Error(ErrorCode.STATE_MISMATCH, 'callback `state` does not match the flow session');
  }

  // The provider bounced back an error, not a code. Only interpreted once
  // the callback is proven to belong to this flow, so a forged cross-site
  // link cannot plant text in the victim's error; the free-text description
  // stays in `details`, out of `message`.
  if (isNonEmptyString(query.error)) {
    throw new OAuth2Error(ErrorCode.PROVIDER_ERROR, `${provider.id} returned ${query.error}`, {
      details: { error: query.error, error_description: query.error_description },
    });
  }

  // the same user who started the flow must finish it.
  if (session.sessionBinding !== undefined) {
    if (
      !isNonEmptyString(opts.sessionBinding) ||
      !timingSafeEqualString(opts.sessionBinding, String(session.sessionBinding))
    ) {
      throw new OAuth2Error(ErrorCode.SESSION_MISMATCH, 'callback session binding does not match the flow session');
    }
  }

  const ep = await resolveEndpoints(provider);

  // RFC 9207 `iss` response param. When the provider advertises that it
  // returns `iss` (discovery `authorization_response_iss_parameter_supported`,
  // or a preset opt-in), its ABSENCE is rejected — otherwise an attacker could
  // strip `iss` to skip the mix-up check. Providers that never send `iss`
  // (plain OAuth2 presets) stay protected by the per-provider callback route,
  // the `state`/session binding, and — for OIDC — the id_token `iss` check.
  if (ep.issParameterSupported === true && !isNonEmptyString(query.iss)) {
    throw new OAuth2Error(
      ErrorCode.ISSUER_MISMATCH,
      `${provider.id} advertises the iss response parameter but the callback omitted it`,
    );
  }

  // An exact string is compared directly; a multi-tenant validator function
  // (Entra common/organizations/consumers) is RUN against the claimed iss —
  // skipping it would leave exactly the tenants that most need the check
  // unprotected.
  if (query.iss !== undefined) {
    const expected = provider.def.expectedIssuer ?? ep.issuer;
    if (isFunction(expected)) {
      if (!expected(query.iss)) {
        throw new OAuth2Error(ErrorCode.ISSUER_MISMATCH, `callback iss ${JSON.stringify(query.iss)} does not match`);
      }
    } else if (isNonEmptyString(expected) && query.iss !== expected) {
      throw new OAuth2Error(ErrorCode.ISSUER_MISMATCH, `callback iss ${JSON.stringify(query.iss)} does not match`);
    }
  }

  if (!isNonEmptyString(query.code)) {
    throw new OAuth2Error(ErrorCode.PROVIDER_ERROR, `${provider.id} callback is missing the authorization code`);
  }

  // token exchange replays the exact redirect_uri.
  /** @type {Record<string, string>} */
  const tokenParams = {
    grant_type: 'authorization_code',
    code: query.code,
    redirect_uri: redirectUri,
  };
  if (session.codeVerifier) {
    tokenParams.code_verifier = session.codeVerifier;
  }
  const { params: authedParams, headers: authHeaders } = applyClientAuth(
    provider,
    tokenParams,
    await clientSecretOf(provider),
  );

  const tokens = await postForm(ep.tokenEndpoint, authedParams, {
    headers: { ...provider.def.tokenHeaders, ...authHeaders },
    errorCode: ErrorCode.TOKEN_EXCHANGE_FAILED,
  });

  // granted scope narrower than requested → warn, not fail. Compare
  // against the scopes THIS flow actually requested (carried on the
  // session), not the provider defaults — a caller that widened or
  // narrowed the request per-authorize would otherwise get a bogus
  // warning (or none at all).
  const requested = isArray(session.requestedScope) ? session.requestedScope : resolveScopes(provider, undefined);
  const narrowed = narrowedScopes(requested, tokens.scope);
  if (narrowed.length > 0) {
    warnings.push(warn(WarningCode.SCOPE_NARROWED, `provider did not grant: ${narrowed.join(' ')}`));
  }

  // OIDC id_token verification.
  /** @type {Record<string, unknown> | undefined} */
  let idClaims;
  if (provider.kind === 'oidc') {
    if (!isNonEmptyString(tokens.id_token)) {
      throw new OAuth2Error(ErrorCode.ID_TOKEN_INVALID, `${provider.id} did not return an id_token`);
    }
    if (!isNonEmptyString(ep.jwksUri)) {
      throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `provider ${provider.id} is OIDC but has no jwks_uri`);
    }
    // The nonce is minted at flow start; a session without one was tampered
    // with or came from a client-held store, so replay protection is gone.
    if (!isNonEmptyString(session.nonce)) {
      throw new OAuth2Error(ErrorCode.NONCE_MISMATCH, 'flow session carries no nonce to bind the id_token to');
    }
    provider._jwks ??= createJwksResolver(ep.jwksUri, provider.def.jwksOptions);
    const verified = await verifyIdToken(tokens.id_token, {
      jwks: provider._jwks,
      issuer: ep.issuer,
      clientId: provider.clientId,
      nonce: session.nonce,
      clockTolerance: opts.clockTolerance,
      algs: provider.def.idTokenAlgs ?? DEFAULT_ID_TOKEN_ALGS,
      requireAtHash: provider.def.requireAtHash,
      maxAge: provider.def.idTokenMaxAge,
      accessToken: isNonEmptyString(tokens.access_token) ? tokens.access_token : undefined,
      code: query.code,
    });
    idClaims = verified.claims;
  }

  // Resolve the user. Start from id_token claims (Apple has no userinfo)
  // and layer the userinfo endpoint on top when there is one.
  /** @type {Record<string, unknown>} */
  let raw = idClaims ? { ...idClaims } : {};
  /** @type {Record<string, unknown> | undefined} */
  let userinfo;
  if (isNonEmptyString(ep.userinfoEndpoint) && isNonEmptyString(tokens.access_token)) {
    const info = await getJson(
      ep.userinfoEndpoint,
      { token: tokens.access_token },
      { headers: provider.def.userinfoHeaders ?? provider.def.tokenHeaders, errorCode: ErrorCode.USERINFO_FAILED },
    );
    // the userinfo subject must be the id_token subject.
    if (idClaims && isNonEmptyString(info.sub) && info.sub !== idClaims.sub) {
      throw new OAuth2Error(ErrorCode.SUB_MISMATCH, 'userinfo sub does not match the id_token sub');
    }
    userinfo = info;
    raw = { ...raw, ...info };

    // github-style secondary email fetch.
    if (isNonEmptyString(provider.def.emailEndpoint)) {
      const emails = await getJson(
        provider.def.emailEndpoint,
        { token: tokens.access_token },
        { headers: provider.def.userinfoHeaders ?? provider.def.tokenHeaders, errorCode: ErrorCode.USERINFO_FAILED },
      );
      raw.emails = emails;
    }
  }

  const mapped = provider.def.mapUser(raw, idClaims);
  if (!isNonEmptyString(mapped.sub)) {
    throw new OAuth2Error(ErrorCode.SUB_MISMATCH, `${provider.id} did not yield a stable subject id`);
  }

  // An email that is not positively verified must not be used to link
  // accounts (Entra's mutable `email`, Facebook, GitHub without
  // `user:email`: the nOAuth account-takeover class). A provider that
  // merely omits the flag counts as unverified too.
  /** @type {Record<string, unknown>} */
  const fields = { ...mapped };
  for (const [key, value] of Object.entries(provider.def.mapCallbackParams?.(query) ?? {})) {
    fields[key] ??= value;
  }
  if (isNonEmptyString(mapped.email) && mapped.emailVerified !== true) {
    const policy = opts.unverifiedEmail ?? 'omit';
    if (policy === 'reject') {
      throw new OAuth2Error(ErrorCode.EMAIL_UNVERIFIED, `${provider.id} did not report the email as verified`);
    }
    warnings.push(
      warn(
        WarningCode.EMAIL_UNVERIFIED,
        mapped.emailVerified === false
          ? `${provider.id} reports the email as unverified`
          : `${provider.id} does not report the email as verified`,
      ),
    );
    if (policy === 'omit') {
      fields.unverifiedEmail = mapped.email;
      delete fields.email;
    }
  }

  /** @type {NormalizedUser} */
  const user = { ...fields, provider: provider.id, raw };
  return { tokens, user, warnings, idTokenClaims: idClaims, userinfo };
}

// SCOPES

/**
 * @param {ResolvedProvider} provider
 * @param {string[] | undefined} override
 * @returns {string[]}
 */
function resolveScopes(provider, override) {
  const base = override ?? provider.scope ?? provider.def.defaultScopes ?? [];
  // OIDC issues an id_token off the `openid` scope. A provider that
  // rejects an explicit `openid` (Apple) opts out with autoOpenidScope.
  if (provider.kind === 'oidc' && provider.def.autoOpenidScope !== false && !base.includes('openid')) {
    return ['openid', ...base];
  }
  return base;
}

/**
 * @param {string[]} requested
 * @param {unknown} grantedScope  the token response `scope` (space-delimited)
 * @returns {string[]}
 */
function narrowedScopes(requested, grantedScope) {
  if (!isNonEmptyString(grantedScope)) {
    return [];
  }
  const granted = new Set(grantedScope.split(/\s+/));
  return requested.filter(s => s !== 'openid' && !granted.has(s));
}

/**
 * The secret to authenticate with right now: minted by the preset (Apple) or
 * the static one.
 *
 * @param {ResolvedProvider} provider
 * @returns {Promise<string | undefined>}
 */
export async function clientSecretOf(provider) {
  return provider.clientSecretProvider ? provider.clientSecretProvider() : provider.clientSecret;
}

/**
 * Apply client authentication to a set of token-endpoint params. The
 * default is `client_secret_post` (credentials in the body); a provider
 * can declare `clientAuth: 'basic'` to send HTTP Basic instead (some
 * providers, e.g. X/Twitter, require it). `client_id` always rides in
 * the body — providers accept it there regardless of the auth style.
 *
 * @param {ResolvedProvider} provider
 * @param {Record<string,string>} params
 * @param {string} [clientSecret]  from {@link clientSecretOf}; the static one when omitted
 * @returns {{ params: Record<string,string>, headers: Record<string,string> }}
 */
export function applyClientAuth(provider, params, clientSecret = provider.clientSecret) {
  const out = { ...params, client_id: provider.clientId };
  /** @type {Record<string,string>} */
  const headers = {};
  if (isNonEmptyString(clientSecret)) {
    if (provider.def.clientAuth === 'basic') {
      const creds = Buffer.from(`${formEncode(provider.clientId)}:${formEncode(clientSecret)}`).toString('base64');
      headers.authorization = `Basic ${creds}`;
    } else {
      out.client_secret = clientSecret;
    }
  }
  return { params: out, headers };
}

/**
 * application/x-www-form-urlencoded encoding of a credential (RFC 6749 §2.3.1).
 *
 * @param {string} value
 * @returns {string}
 */
function formEncode(value) {
  return encodeURIComponent(value)
    .replace(/%20/g, '+')
    .replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * @param {string} code
 * @param {string} message
 * @returns {Warning}
 */
function warn(code, message) {
  return { code, message };
}

/**
 * @typedef {Object} Warning
 * @property {string} code
 * @property {string} message
 *
 * @typedef {NormalizedUserFields & { provider: string, raw: Record<string, unknown> }} NormalizedUser
 * @typedef {ReturnType<ReturnType<typeof defineProvider>>} ResolvedProvider
 */
