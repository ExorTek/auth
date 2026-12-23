/**
 * Pushed Authorization Requests — PAR (RFC 9126). The client POSTs the
 * authorization parameters through the authenticated back channel and
 * receives a `request_uri` to use at the authorization endpoint, so the
 * parameters never ride the front channel or browser history. When the
 * server (or a client's registration) requires PAR, the plain
 * front-channel authorize request is refused.
 *
 * Only authorization request parameters are stored, within a byte budget,
 * and one client may push a bounded number of requests per PAR lifetime: a
 * record is held for that whole lifetime, and a public client authenticates
 * with its `client_id` alone. The record is consumed once at `/authorize`;
 * all the security validation (PKCE, redirect_uri, scope, resource, RAR)
 * runs there, against the identical params, so PAR adds a confidential
 * channel without duplicating the checks.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { randomToken } from '../../internal/state.js';
import { json } from '../response.js';
import { postEndpoint } from './_endpoint.js';
import { resolveDpopBinding } from '../security/dpop.js';
import { requestedResources } from '../security/resource.js';
import { verifyRequestObject } from '../security/jar-jarm.js';
import { resolvePkceChallenge } from '../security/pkce.js';
import { validateAuthorizationDetails } from '../security/rar.js';
import { assertWithinCeiling, parseScope, scopeCeiling } from '../security/scope.js';
import { requireRegisteredRedirectUri } from './authorize.js';
import { requiresSignedRequestObject, SIGNED_REQUEST_PARAM } from '../security/signed-request.js';

const REQUEST_URI_PREFIX = 'urn:ietf:params:oauth:request_uri:';

// The authorization request parameters `/authorize` reads. Anything else in
// the pushed form (client credentials, unknown fields) is not stored.
const AUTHORIZATION_PARAMS = new Set([
  'response_type',
  'redirect_uri',
  'scope',
  'state',
  'code_challenge',
  'code_challenge_method',
  'nonce',
  'resource',
  'authorization_details',
  'response_mode',
  'prompt',
  'max_age',
  'acr_values',
  'login_hint',
  'id_token_hint',
  'ui_locales',
  'claims_locales',
  'display',
  'claims',
  'dpop_jkt',
]);

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createParHandler(config) {
  return postEndpoint(config, 'PAR', async (req, client) => {
    // RFC 9126 §2.1: a PAR request must not itself carry a request_uri.
    if (isNonEmptyString(req.form.request_uri)) {
      throw new ServerError(
        ProtocolError.INVALID_REQUEST,
        'a pushed authorization request must not contain request_uri',
      );
    }
    // The pushed client_id must match the authenticated client.
    if (isNonEmptyString(req.form.client_id) && req.form.client_id !== client.clientId) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'client_id does not match the authenticated client');
    }

    const signed = isNonEmptyString(req.form.request);
    if (requiresSignedRequestObject(config, client) && !signed) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'this client requires a signed request object');
    }

    // A DPoP proof at PAR pre-binds the eventual code to the client key
    // (RFC 9449 §10.1) via `dpop_jkt`.
    const { dpopJkt } = await resolveDpopBinding(req, config, client, { htu: config.endpoints.par });

    // RFC 9126 §3: a pushed request may itself be a JAR request object.
    // Verify it now, while the client is authenticated, and store the
    // parameters it carries — never the unverified JWT.
    const source = signed ? await verifyRequestObject(req.form.request, client.clientId, config) : req.form;
    // RFC 9126 §2.1: an unacceptable request is refused at push time. `/authorize`
    // checks it again, against the lists as they are then.
    assertAuthorizationRequest(source, client, config);
    // RFC 9449 §10.1: the proof key and a `dpop_jkt` sent with it must agree.
    if (isNonEmptyString(dpopJkt) && source.dpop_jkt !== undefined && source.dpop_jkt !== dpopJkt) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'dpop_jkt does not match the key of the DPoP proof');
    }
    const params = collectParams(source, client.clientId, dpopJkt);
    if (signed) {
      params[SIGNED_REQUEST_PARAM] = true;
    }
    if (Buffer.byteLength(JSON.stringify(params)) > config.parMaxRequestBytes) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'the pushed authorization request is too large');
    }
    // Counted per PAR lifetime, so one client cannot fill the store that every
    // other client shares. `createServer` always resolves an attempts store.
    const attempts = /** @type {import('../stores.js').AttemptStore} */ (config.stores.attempts);
    const pushes = await attempts.incr(`par:${client.clientId}`, config.parTtlMs);
    if (pushes > config.parMaxPerClient) {
      throw new ServerError(ProtocolError.TEMPORARILY_UNAVAILABLE, 'too many pending pushed authorization requests', {
        status: 429,
        headers: { 'retry-after': String(Math.ceil(config.parTtlMs / 1000)) },
      });
    }
    const requestUri = REQUEST_URI_PREFIX + randomToken();
    await config.stores.par.save(requestUri, params, config.parTtlMs);

    return json(201, {
      request_uri: requestUri,
      expires_in: Math.floor(config.parTtlMs / 1000),
    });
  });
}

/**
 * The checks `/authorize` runs on the request itself, run at push time
 * (RFC 9126 §2.1) so a request that would be refused is never stored.
 *
 * @param {Record<string, any>} source
 * @param {import('../clients.js').Client} client
 * @param {import('../config.js').ResolvedServerConfig} config
 */
function assertAuthorizationRequest(source, client, config) {
  requireRegisteredRedirectUri(source.redirect_uri, client);
  if (source.response_type !== 'code') {
    throw new ServerError(ProtocolError.UNSUPPORTED_RESPONSE_TYPE, 'only response_type=code is supported');
  }
  if (!client.responseTypes.includes('code')) {
    throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client is not permitted the code response type');
  }
  if (
    source.response_mode !== undefined &&
    !(config.jarm ? ['query', 'jwt'] : ['query']).includes(source.response_mode)
  ) {
    throw new ServerError(
      ProtocolError.INVALID_REQUEST,
      `unsupported response_mode ${JSON.stringify(source.response_mode)}`,
    );
  }
  resolvePkceChallenge(source, { redirectableState: undefined });
  assertWithinCeiling(parseScope(source.scope), scopeCeiling(client, config));
  requestedResources(source.resource, config, client);
  validateAuthorizationDetails(source.authorization_details, { allowedTypes: config.authorizationDetailsTypes });
}

/**
 * @param {Record<string, unknown>} form
 * @param {string} clientId
 * @param {string | undefined} dpopJkt
 * @returns {Record<string, unknown>}
 */
function collectParams(form, clientId, dpopJkt) {
  /** @type {Record<string, unknown>} */
  const params = {};
  for (const [key, value] of Object.entries(form)) {
    if (AUTHORIZATION_PARAMS.has(key)) {
      params[key] = value;
    }
  }
  params.client_id = clientId;
  if (isNonEmptyString(dpopJkt)) {
    params.dpop_jkt = dpopJkt;
  }
  return params;
}
