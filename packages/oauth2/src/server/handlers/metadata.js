/**
 * Authorization Server Metadata (RFC 8414) — the document a client (or
 * `@exortek/oauth2`'s own RP-side `discover()`) fetches from
 * `/.well-known/oauth-authorization-server` to auto-configure. This is
 * the producing half; `internal/discovery.js` is the consuming half, and
 * both speak the same snake_case wire vocabulary.
 *
 * The document is built once from the server config and is cacheable
 * (unlike token responses, which are `no-store`).
 */
import { isArray, isNonEmptyString } from '@exortek/shared/predicates';

import { CLIENT_JWS_ALGS } from '../../internal/algs.js';

const DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';

/**
 * Assemble the metadata document from the resolved server config. Only
 * capabilities the server actually offers are advertised — an absent
 * endpoint (e.g. no device grant) is omitted, not sent empty.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {Record<string, unknown>}
 */
export function buildMetadata(config) {
  const { issuer, endpoints, grantTypes, scopes, authMethods, dpopAlgs, requirePar } = config;

  /** @type {Record<string, unknown>} */
  const doc = {
    issuer,
    authorization_endpoint: endpoints.authorization,
    token_endpoint: endpoints.token,
    // RFC 8414 requires response_types_supported; this AS is code-only
    // (OAuth 2.1 drops the implicit and hybrid response types).
    response_types_supported: ['code'],
    // `jwt` (JARM, RFC 9101) is advertised only when the server can sign it.
    response_modes_supported: config.jarm ? ['query', 'jwt'] : ['query'],
    // JARM: the algorithm authorization responses (success and error) are signed with.
    ...(config.jarm && isNonEmptyString(config.jarm.alg)
      ? { authorization_signing_alg_values_supported: [config.jarm.alg] }
      : {}),
    grant_types_supported: grantTypes,
    token_endpoint_auth_methods_supported: authMethods,
    // RFC 8414 §2: required once a JWT-based client authentication is offered.
    ...clientJwtAlgs(authMethods),
    // PKCE S256 only — `plain` is never offered (OAuth 2.1).
    code_challenge_methods_supported: ['S256'],
    // RFC 9207 — this server always returns `iss` on the authorization
    // response, the strongest mix-up defense.
    authorization_response_iss_parameter_supported: true,
  };

  if (isNonEmptyString(config.jwksUri)) {
    doc.jwks_uri = config.jwksUri;
  }

  // OpenID Provider fields — only when an id_token signer is configured.
  // `scopes_supported` then always advertises `openid`.
  const oidcScopes = config.oidcEnabled ? withOpenid(scopes) : scopes;
  if (isArray(oidcScopes) && oidcScopes.length > 0) {
    doc.scopes_supported = oidcScopes;
  }
  if (config.oidcEnabled) {
    doc.subject_types_supported = isArray(config.oidc?.subjectTypes) ? config.oidc.subjectTypes : ['public'];
    doc.id_token_signing_alg_values_supported = [
      /** @type {NonNullable<typeof config.idTokenSigner>} */ (config.idTokenSigner).alg,
    ];
    if (isNonEmptyString(config.oidc?.userinfoEndpoint)) {
      doc.userinfo_endpoint = config.oidc.userinfoEndpoint;
    }
    if (isArray(config.oidc?.claimsSupported) && config.oidc.claimsSupported.length > 0) {
      doc.claims_supported = config.oidc.claimsSupported;
    }
  }
  // JAR (RFC 9101) request objects are accepted; the OIDC `claims`
  // parameter is not. A `request_uri` is accepted only as a PAR URN, never
  // fetched from the client (OIDC Discovery defaults it to true otherwise).
  doc.request_parameter_supported = true;
  doc.request_uri_parameter_supported = false;
  doc.require_request_uri_registration = false;
  doc.claims_parameter_supported = false;
  // RFC 9101 §10.5: advertised only when every client must send one.
  if (config.requireSignedRequestObject === true) {
    doc.require_signed_request_object = true;
  }
  // RFC 8705 §3.3: certificate-authenticated clients get `cnf.x5t#S256` tokens.
  // No `mtls_endpoint_aliases`: mTLS uses the same endpoints as everything else.
  if (authMethods.includes('tls_client_auth') || authMethods.includes('self_signed_tls_client_auth')) {
    doc.tls_client_certificate_bound_access_tokens = true;
  }
  if (isArray(config.authorizationDetailsTypes) && config.authorizationDetailsTypes.length > 0) {
    doc.authorization_details_types_supported = config.authorizationDetailsTypes;
  }
  // Introspection authenticates the client like the token endpoint does, but
  // an unauthenticated (`none`) caller may not use it. Revocation accepts a
  // public client too, which must be able to revoke its own tokens.
  const authenticatedMethods = authMethods.filter(method => method !== 'none');
  if (isNonEmptyString(endpoints.introspection)) {
    doc.introspection_endpoint = endpoints.introspection;
    doc.introspection_endpoint_auth_methods_supported = authenticatedMethods;
  }
  if (isNonEmptyString(endpoints.revocation)) {
    doc.revocation_endpoint = endpoints.revocation;
    doc.revocation_endpoint_auth_methods_supported = authMethods;
  }
  if (isNonEmptyString(endpoints.par)) {
    doc.pushed_authorization_request_endpoint = endpoints.par;
    // RFC 9126 §5 — advertise when PAR is mandatory server-wide.
    doc.require_pushed_authorization_requests = requirePar === true;
  }
  // Advertised only when the device grant is actually enabled.
  if (isNonEmptyString(endpoints.deviceAuthorization) && grantTypes.includes(DEVICE_GRANT)) {
    doc.device_authorization_endpoint = endpoints.deviceAuthorization;
  }
  // RFC 7591 §3 — advertise dynamic registration only when it is enabled.
  if (config.registrationEnabled && isNonEmptyString(endpoints.registration)) {
    doc.registration_endpoint = endpoints.registration;
  }
  if (isArray(dpopAlgs) && dpopAlgs.length > 0) {
    // RFC 9449 §5.1 — advertise the DPoP proof signing algs we accept.
    doc.dpop_signing_alg_values_supported = dpopAlgs;
  }

  return doc;
}

/**
 * Ensure `openid` heads the advertised scope list (OpenID Providers).
 *
 * @param {string[] | undefined} scopes
 * @returns {string[]}
 */
function withOpenid(scopes) {
  const base = isArray(scopes) ? scopes : [];
  return base.includes('openid') ? base : ['openid', ...base];
}

/**
 * `token_endpoint_auth_signing_alg_values_supported` for the JWT-based
 * methods on offer: the asymmetric algorithms for `private_key_jwt`, HS256
 * for `client_secret_jwt`.
 *
 * @param {string[]} authMethods
 * @returns {{ token_endpoint_auth_signing_alg_values_supported?: string[] }}
 */
function clientJwtAlgs(authMethods) {
  const algs = [
    ...(authMethods.includes('private_key_jwt') ? CLIENT_JWS_ALGS : []),
    ...(authMethods.includes('client_secret_jwt') ? ['HS256'] : []),
  ];
  return algs.length > 0 ? { token_endpoint_auth_signing_alg_values_supported: algs } : {};
}

/**
 * Build the cacheable metadata handler. The document is computed once at
 * server-construction time.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {() => import('../response.js').ServerResponse}
 */
export function createMetadataHandler(config) {
  const body = JSON.stringify(buildMetadata(config));
  return function metadataHandler() {
    return {
      status: 200,
      headers: {
        'content-type': 'application/json',
        // Metadata is stable; let clients and caches keep it.
        'cache-control': 'public, max-age=3600',
      },
      body,
    };
  };
}
