/**
 * Dynamic Client Registration endpoint (RFC 7591). A client POSTs its
 * metadata as JSON and the server mints a `client_id` (and, for a
 * confidential auth method, a `client_secret`), persists it through the
 * registry, and returns the RFC 7591 §3.2.1 response.
 *
 * Secure by default: registration is **opt-in** and, unless
 * a deployment explicitly opens it (`registration.open: true`), requires an
 * initial access token (RFC 7591 §3) — an open `/register` is an abuse
 * vector (anyone can mint clients). The submitted metadata is validated and
 * frozen through {@link import('../clients.js').defineClient}, so a
 * registration can never produce a malformed or downgraded client.
 */
import { parseBearer } from '@exortek/shared/http';
import { timingSafeEqualString } from '@exortek/shared/timing-safe';
import { isArray, isBoolean, isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { OAuth2Error } from '../../internal/errors.js';
import { randomToken } from '../../internal/state.js';
import { json } from '../response.js';
import { noBodyHint, postEndpoint } from './_endpoint.js';

const SECRET_BASED = new Set(['client_secret_basic', 'client_secret_post', 'client_secret_jwt']);

// What a registrant may ask for unless the deployment widens it. The
// client_credentials / device / token-exchange grants act without a user
// in the loop, so a self-registered client gets them only when the
// deployment lists them in `registration.allowedGrants`.
const DEFAULT_ALLOWED_GRANTS = ['authorization_code', 'refresh_token'];
// RFC 7591 §3: the initial access token is an OAuth 2.0 Bearer token.
const BEARER_CHALLENGE = 'Bearer realm="oauth2"';
// mTLS methods need key material (subject DN / thumbprint) that RFC 7591
// metadata here does not carry, so they are registered out of band.
export const DEFAULT_ALLOWED_AUTH_METHODS = [
  'none',
  'client_secret_basic',
  'client_secret_post',
  'client_secret_jwt',
  'private_key_jwt',
];

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createRegisterHandler(config) {
  const reg = isObject(config.registration) ? config.registration : {};

  return postEndpoint(
    config,
    'registration',
    async req => {
      if (!isFunction(config.registry.register)) {
        throw new ServerError(
          ProtocolError.INVALID_REQUEST,
          'this server does not support dynamic client registration',
        );
      }

      await authorizeRegistration(req, reg);

      // RFC 7591 §3.1: the body is a JSON client-metadata object.
      const meta = req.form;
      if (!isObject(meta) || Object.keys(meta).length === 0) {
        throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, `client metadata is required${noBodyHint(req)}`);
      }

      const issuedAtMs = Date.now();
      const clientConfig = buildClientConfig(meta, reg, config, issuedAtMs);
      let client;
      try {
        client = await config.registry.register(clientConfig);
      } catch (err) {
        // A validation failure from defineClient is a client-metadata error,
        // not a server fault.
        if (err instanceof OAuth2Error) {
          throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, err.message);
        }
        throw err;
      }
      if (!isObject(client) || !isNonEmptyString(client.clientId)) {
        throw new ServerError(ProtocolError.SERVER_ERROR, 'the client registry did not return the registered client', {
          status: 500,
        });
      }

      return json(201, buildResponse(client, clientConfig, issuedAtMs));
    },
    { authenticate: false },
  );
}

/**
 * Gate registration behind an initial access token unless explicitly opened.
 *
 * @param {import('../request.js').ServerRequest} req
 * @param {Record<string, any>} reg
 */
async function authorizeRegistration(req, reg) {
  // A custom predicate takes over entirely.
  if (isFunction(reg.authorize)) {
    const ok = await reg.authorize(req);
    if (!ok) {
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'registration is not authorized', {
        headers: { 'www-authenticate': BEARER_CHALLENGE },
      });
    }
    return;
  }
  if (reg.open === true) {
    return;
  }
  if (!isNonEmptyString(reg.initialAccessToken)) {
    // Neither opened nor gated by a token → refuse rather than run open.
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'dynamic registration requires an initial access token', {
      headers: { 'www-authenticate': BEARER_CHALLENGE },
    });
  }
  const presented = parseBearer(req.header('authorization'));
  if (!isNonEmptyString(presented)) {
    // RFC 6750 §3.1: no error code when no credentials were sent.
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'an initial access token is required to register', {
      headers: { 'www-authenticate': BEARER_CHALLENGE },
    });
  }
  if (!timingSafeEqualString(presented, reg.initialAccessToken)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'a valid initial access token is required to register', {
      headers: { 'www-authenticate': `${BEARER_CHALLENGE}, error="invalid_token"` },
    });
  }
}

/**
 * Map RFC 7591 snake_case metadata onto the internal client config, layering
 * the deployment's `registration.defaults` under the request. The server owns
 * the generated `client_id` / `client_secret`.
 *
 * Registrant-supplied `grant_types`, `scope` and `token_endpoint_auth_method`
 * are checked against what the deployment allows; the deployment's own
 * `defaults` are trusted as configured.
 *
 * @param {Record<string, any>} meta
 * @param {Record<string, any>} reg
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {number} issuedAtMs
 * @returns {import('../clients.js').ClientConfig}
 */
function buildClientConfig(meta, reg, config, issuedAtMs) {
  const defaults = isObject(reg.defaults) ? reg.defaults : {};
  const redirectUris = meta.redirect_uris ?? defaults.redirectUris;

  const requestedAuthMethod = meta.token_endpoint_auth_method;
  if (requestedAuthMethod !== undefined) {
    const allowed = isArray(reg.allowedAuthMethods) ? reg.allowedAuthMethods : DEFAULT_ALLOWED_AUTH_METHODS;
    if (!allowed.includes(requestedAuthMethod)) {
      throw new ServerError(
        ProtocolError.INVALID_CLIENT_METADATA,
        `token_endpoint_auth_method ${JSON.stringify(requestedAuthMethod)} is not permitted for registration`,
      );
    }
  }
  const authMethod = requestedAuthMethod ?? defaults.tokenEndpointAuthMethod ?? 'client_secret_basic';

  const requestedGrants = toArray(meta.grant_types);
  if (requestedGrants) {
    const allowed = isArray(reg.allowedGrants) ? reg.allowedGrants : DEFAULT_ALLOWED_GRANTS;
    for (const grant of requestedGrants) {
      if (!allowed.includes(grant)) {
        throw new ServerError(
          ProtocolError.INVALID_CLIENT_METADATA,
          `grant_type ${JSON.stringify(grant)} is not permitted for registration`,
        );
      }
    }
  }
  // RFC 7591 §2 / §3.2.2: a client using a redirect-based grant must supply
  // at least one redirect URI.
  const grantTypes = requestedGrants ?? defaults.grantTypes ?? ['authorization_code'];
  const usesRedirect = grantTypes.includes('authorization_code');
  if (usesRedirect && (!isArray(redirectUris) || redirectUris.length === 0)) {
    throw new ServerError(ProtocolError.INVALID_REDIRECT_URI, 'redirect_uris is required for this grant');
  }

  /** @type {import('../clients.js').ClientConfig} */
  const cfg = {
    clientId: randomToken(),
    redirectUris: isArray(redirectUris) ? redirectUris : [],
    tokenEndpointAuthMethod: authMethod,
    grantTypes,
    // A registrant chooses its own metadata, so it is never trusted to go
    // without consent; `defaults` cannot turn this on either.
    skipConsent: false,
  };
  if (isArray(defaults.resources)) {
    cfg.resources = defaults.resources;
  }
  if (SECRET_BASED.has(authMethod)) {
    cfg.clientSecret = randomToken(48);
  }
  const responseTypes = toArray(meta.response_types) ?? defaults.responseTypes;
  // This server is code-only (metadata `response_types_supported`).
  if (responseTypes && responseTypes.some((/** @type {string} */ t) => t !== 'code')) {
    throw new ServerError(
      ProtocolError.INVALID_CLIENT_METADATA,
      'response_types: only "code" is supported by this server',
    );
  }
  if (responseTypes) {
    cfg.responseTypes = responseTypes;
  }
  const requestedScope = isNonEmptyString(meta.scope) ? meta.scope.split(/\s+/).filter(Boolean) : undefined;
  if (requestedScope && !isArray(config.scopes)) {
    throw new ServerError(
      ProtocolError.INVALID_CLIENT_METADATA,
      'scope cannot be registered: this server has no scopes list to check it against',
    );
  }
  if (requestedScope && isArray(config.scopes)) {
    for (const s of requestedScope) {
      if (!config.scopes.includes(s)) {
        throw new ServerError(
          ProtocolError.INVALID_CLIENT_METADATA,
          `scope ${JSON.stringify(s)} is not supported by this server`,
        );
      }
    }
  }
  // No scope asked for and no deployment default: an empty ceiling, never
  // "every scope the server knows".
  const scope = requestedScope ?? defaults.scope ?? [];
  if (isArray(scope)) {
    cfg.scope = scope;
  }
  // RFC 7591 §2: jwks and jwks_uri MUST NOT both be present.
  if (meta.jwks !== undefined && meta.jwks_uri !== undefined) {
    throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, 'jwks and jwks_uri must not both be present');
  }
  if (isNonEmptyString(meta.jwks_uri)) {
    assertFetchableJwksUri(meta.jwks_uri, config.allowJwksHost);
    cfg.jwksUri = meta.jwks_uri;
  }
  if (isObject(meta.jwks)) {
    cfg.jwks = meta.jwks;
  }
  // RFC 9101 §10.5. A registrant may turn the requirement on, never off.
  const signedRequest = meta.require_signed_request_object;
  if (signedRequest !== undefined && !isBoolean(signedRequest)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, 'require_signed_request_object must be a boolean');
  }
  const requireSigned = signedRequest === true ? true : (defaults.requireSignedRequestObject ?? signedRequest);
  if (requireSigned !== undefined) {
    cfg.requireSignedRequestObject = requireSigned;
  }
  // Carry a couple of human-facing fields verbatim so they round-trip in the
  // response (they are not security-relevant).
  if (isNonEmptyString(meta.client_name)) {
    cfg.clientName = meta.client_name;
  }
  if (config.registrationClientTtlMs !== undefined) {
    cfg.expiresAt = issuedAtMs + config.registrationClientTtlMs;
  }
  return cfg;
}

/**
 * @param {import('../clients.js').Client} client
 * @param {import('../clients.js').ClientConfig} cfg
 * @param {number} issuedAtMs
 * @returns {Record<string, unknown>}
 */
function buildResponse(client, cfg, issuedAtMs) {
  /** @type {Record<string, unknown>} */
  const out = {
    client_id: client.clientId,
    client_id_issued_at: Math.floor(issuedAtMs / 1000),
    redirect_uris: client.redirectUris,
    grant_types: client.grantTypes,
    response_types: client.responseTypes,
    token_endpoint_auth_method: client.tokenEndpointAuthMethod,
  };
  if (isNonEmptyString(cfg.clientSecret)) {
    out.client_secret = cfg.clientSecret;
    // RFC 7591 §3.2.1: 0 means the secret does not expire.
    const expiresAt = client.expiresAt ?? cfg.expiresAt;
    out.client_secret_expires_at = expiresAt !== undefined ? Math.floor(expiresAt / 1000) : 0;
  }
  if (isArray(client.scope) && client.scope.length > 0) {
    out.scope = client.scope.join(' ');
  }
  if (client.requireSignedRequestObject === true) {
    out.require_signed_request_object = true;
  }
  if (isNonEmptyString(client.clientName)) {
    out.client_name = client.clientName;
  }
  return out;
}

// HELPERS

/**
 * Apply the `jwks_uri` rules at registration, so a URI the server would
 * refuse to fetch is refused now rather than at the client's first
 * assertion: https only, and the host must pass the host gate.
 *
 * @param {string} uri
 * @param {((hostname: string, url: URL) => boolean) | undefined} allowHost
 */
function assertFetchableJwksUri(uri, allowHost) {
  let url;
  try {
    url = new URL(uri);
  } catch {
    throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, 'jwks_uri is not a valid URL');
  }
  if (url.protocol !== 'https:') {
    throw new ServerError(ProtocolError.INVALID_CLIENT_METADATA, 'jwks_uri must use https');
  }
  if (allowHost !== undefined && !allowHost(url.hostname, url)) {
    throw new ServerError(
      ProtocolError.INVALID_CLIENT_METADATA,
      `jwks_uri host ${JSON.stringify(url.hostname)} is not allowed`,
    );
  }
}

/** @param {unknown} value @returns {string[] | undefined} */
function toArray(value) {
  if (isArray(value)) {
    return value;
  }
  if (isNonEmptyString(value)) {
    return value.split(/\s+/).filter(Boolean);
  }
  return undefined;
}
