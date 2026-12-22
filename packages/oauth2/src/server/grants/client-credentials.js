/**
 * `client_credentials` grant (RFC 6749 §4.4). The client acts for itself,
 * with no resource owner — so it must be a confidential client (a public
 * client has nothing to authenticate with) and no refresh token is issued
 * (§4.4.3). The access-token `sub` is the client itself.
 */
import { isArray, isNonEmptyString } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { packResources, requestedResources } from '../security/resource.js';
import { assertWithinCeiling, parseScope, scopeCeiling } from '../security/scope.js';
import { buildAccessResponse } from './_issue.js';

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {{ config: import('../config.js').ResolvedServerConfig, client: import('../clients.js').Client, dpopJkt?: string, confirmation?: Record<string, string> }} ctx
 * @returns {Promise<Record<string, unknown>>}
 */
export async function clientCredentialsGrant(req, ctx) {
  const { config, client } = ctx;

  if (!client.grantTypes.includes('client_credentials')) {
    throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client may not use the client_credentials grant');
  }
  if (client.isPublic) {
    throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client_credentials requires a confidential client');
  }

  const scope = resolveScope(req.form.scope, client, config);
  const audience = packResources(requestedResources(req.form.resource, config, client));

  // No resource owner: the subject is the client itself.
  return buildAccessResponse(config, {
    subject: client.clientId,
    clientId: client.clientId,
    scope,
    audience,
    dpopJkt: ctx.dpopJkt,
    confirmation: ctx.confirmation,
  });
}

/**
 * A requested scope is validated against the client's scope ceiling (its
 * registered `scope` ∩ the server's advertised `scopes`). With no `scope`
 * requested, the client's registered scope (within that ceiling) is granted —
 * or an empty scope when it registers none; never the full server scope list
 * by default.
 *
 * @param {string | undefined} requested
 * @param {import('../clients.js').Client} client
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {string[]}
 */
function resolveScope(requested, client, config) {
  const ceiling = scopeCeiling(client, config);
  if (!isNonEmptyString(requested)) {
    return isArray(client.scope) ? (ceiling ?? []) : [];
  }
  const asked = parseScope(requested);
  assertWithinCeiling(asked, ceiling);
  return asked;
}
