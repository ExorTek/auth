/**
 * `defineProvider` — the shared descriptor factory every provider preset
 * returns.
 *
 * A preset is thin config: endpoints, capability flags, and a `mapUser`
 * projection. The flow and its security controls live in `../flow/`; which
 * controls apply is derived from the provider `kind` (`oidc` vs `oauth2`),
 * never applied blindly.
 */
import { isArray, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { invalidArgument } from '../internal/guards.js';

/**
 * Non-fatal, degraded-but-not-blocked conditions. Surfaced in
 * `warnings[]` so the caller can react without the flow hard-failing.
 */
export const WarningCode = Object.freeze({
  PKCE_UNSUPPORTED: 'PKCE_UNSUPPORTED',
  SCOPE_NARROWED: 'SCOPE_NARROWED',
  EMAIL_UNVERIFIED: 'EMAIL_UNVERIFIED',
  // The secondary email endpoint (GitHub, Bitbucket) refused the call, e.g.
  // for a token without the email scope; the login has no verified email.
  EMAIL_UNAVAILABLE: 'EMAIL_UNAVAILABLE',
  // The token response had no token_type (RFC 6749 §5.1 makes it REQUIRED);
  // the access token was taken as a bearer token.
  TOKEN_TYPE_MISSING: 'TOKEN_TYPE_MISSING',
});

/** Sent where a provider's API refuses requests without a `User-Agent`. */
export const USER_AGENT = 'exortek-oauth2';

/** Scopes the standard OIDC presets ask for by default. */
export const OIDC_DEFAULT_SCOPES = /** @type {string[]} */ (Object.freeze(['openid', 'email', 'profile']));

/**
 * A provider's user id as a subject string: a non-empty string as is, a
 * non-negative integer (GitHub's numeric ids) as its decimal string, and
 * anything else — missing, `null`, an object, a boolean — as `undefined`,
 * which the callback refuses. `String(raw.id)` would turn a missing id
 * into the subject `"undefined"`.
 *
 * @param {unknown} value
 * @returns {string | undefined}
 */
export function subjectId(value) {
  if (isNonEmptyString(value)) {
    return value;
  }
  return Number.isSafeInteger(value) && /** @type {number} */ (value) >= 0 ? String(value) : undefined;
}

/**
 * The `mapUser` for a provider that returns the registered OIDC claims
 * (OIDC Core §5.1) under their own names.
 *
 * `email_verified` is a boolean in OIDC Core; some OPs send the string
 * `"true"` / `"false"` in UserInfo, which is read the same way. Any other
 * value (`1`, `"yes"`, `"TRUE"`) is not a statement either way and gives
 * `undefined`, so the email counts as unverified.
 *
 * @param {Record<string, unknown>} raw
 * @returns {NormalizedUserFields}
 */
export function mapStandardClaims(raw) {
  const verified = raw.email_verified;
  return {
    sub: /** @type {string} */ (raw.sub),
    email: /** @type {string | undefined} */ (raw.email),
    emailVerified:
      verified === true || verified === 'true' ? true : verified === false || verified === 'false' ? false : undefined,
    name: /** @type {string | undefined} */ (raw.name),
    picture: /** @type {string | undefined} */ (raw.picture),
  };
}

/**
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
 * @property {import('@exortek/jwks/remote').RemoteJWKSOptions} [jwksOptions]  forwarded to the JWKS resolver
 * @property {'post'|'basic'} [clientAuth]                   client authentication at the token endpoint (default `post`)
 * @property {Record<string,string>} [authorizationParams]  extra static auth-request params
 * @property {Record<string,string>} [tokenHeaders]         extra headers on the token/refresh/revoke calls
 * @property {Record<string,string>} [userinfoHeaders]      extra headers on the userinfo/email calls (falls back to tokenHeaders)
 * @property {(raw: Record<string, unknown>, claims?: Record<string, unknown>) => NormalizedUserFields} [mapUser]
 *   required for `oauth2`; `oidc` defaults to {@link mapStandardClaims}
 * @property {(query: Record<string, unknown>) => Partial<NormalizedUserFields>} [mapCallbackParams]
 *   profile fields a provider sends on the callback itself (Apple's first-login `user`). Unsigned, so
 *   only `name` and `picture` are taken, and only where `mapUser` left them empty.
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
 * @property {string} [tenantId]  the Entra tenant (`tid`) — `azure` / `microsoft` only
 */

/**
 * Define a provider. Returns a factory that a consumer calls with their
 * per-app credentials; the result is passed to `createOAuth`.
 *
 * A preset whose definition depends on a per-app value (a tenant, an API
 * version) passes a function instead; it gets the app options and is checked
 * on each call.
 *
 * @template {ProviderAppOptions} [O=ProviderAppOptions]
 * @param {ProviderDefinition | ((appOptions: O) => ProviderDefinition)} def
 * @returns {ProviderFactory<O>}
 */
export function defineProvider(def) {
  const fixed = isFunction(def) ? undefined : checkDefinition(def);

  return function createProvider(appOptions = /** @type {O} */ ({})) {
    const resolved = fixed ?? checkDefinition(/** @type {Function} */ (def)(appOptions));
    if (!isNonEmptyString(appOptions.clientId)) {
      throw invalidArgument(`provider ${resolved.id} requires a clientId`);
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
      /** @type {import('../flow/endpoints.js').ResolvedEndpoints | null} */
      _endpoints: null,
      /** @type {import('../internal/id-token.js').JwksResolver | null} */
      _jwks: null,
      /** @type {string | null}  the jwks_uri `_jwks` was built for */
      _jwksUri: null,
    };
  };
}

/**
 * What a preset exports: called with the app's credentials, it returns the
 * provider to pass to `createOAuth`. `O` is the options object the preset
 * accepts — {@link ProviderAppOptions}, plus any preset-specific fields.
 *
 * @template {ProviderAppOptions} [O=ProviderAppOptions]
 * @typedef {(appOptions: O) => ResolvedProvider} ProviderFactory
 */

/**
 * @param {ProviderDefinition} def
 * @returns {ProviderDefinition & { mapUser: NonNullable<ProviderDefinition['mapUser']> }}
 */
function checkDefinition(def) {
  if (!isObject(def) || !isNonEmptyString(def.id) || (def.kind !== 'oidc' && def.kind !== 'oauth2')) {
    throw invalidArgument('defineProvider requires an { id, kind } definition');
  }
  const mapUser = def.mapUser ?? (def.kind === 'oidc' ? mapStandardClaims : undefined);
  if (!isFunction(mapUser)) {
    throw invalidArgument(`provider ${def.id} must supply a mapUser function`);
  }
  // An OIDC provider's id_token is verified against its issuer; with none
  // configured the `iss` check would silently be skipped.
  if (def.kind === 'oidc' && !isNonEmptyString(def.issuer) && !isFunction(def.issuer)) {
    throw invalidArgument(`OIDC provider ${def.id} requires an issuer`);
  }
  return { ...def, mapUser };
}

/**
 * @typedef {Object} Warning
 * @property {string} code
 * @property {string} message
 *
 * @typedef {NormalizedUserFields & { provider: string, raw: Record<string, unknown>, unverifiedEmail?: string }} NormalizedUser
 *   `unverifiedEmail` holds an email the provider did not report as verified (`security.unverifiedEmail: 'omit'`)
 *
 * @typedef {Object} ResolvedProvider
 * @property {true} __oauth2Provider
 * @property {string} id
 * @property {ProviderDefinition['kind']} kind
 * @property {ProviderDefinition & { mapUser: NonNullable<ProviderDefinition['mapUser']> }} def
 * @property {string} clientId
 * @property {string} [clientSecret]
 * @property {(() => Promise<string>) | null} clientSecretProvider  set by presets that mint the secret (Apple)
 * @property {string[]} [scope]
 * @property {string} [redirectUriOverride]
 * @property {import('../flow/endpoints.js').ResolvedEndpoints | null} _endpoints
 * @property {import('../internal/id-token.js').JwksResolver | null} _jwks
 * @property {string | null} _jwksUri
 */
