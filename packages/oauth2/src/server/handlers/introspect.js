/**
 * Token introspection endpoint (RFC 7662). An authenticated caller (a
 * protected resource, or the client itself) submits a `token` and learns
 * whether it is active and, if so, its metadata. A refresh token is
 * resolved from the store; a JWT access token is verified through the
 * issuer strategy. An unknown, expired, or reused token is simply
 * `{ active: false }` — never an error, and never leaking why.
 *
 * The endpoint requires client authentication (RFC 7662 §2.1) so it can't
 * be used as an open token oracle. By default (`introspection: 'own'`) a
 * client may introspect only its OWN tokens — a token owned by a different
 * client reads back inactive, so no client becomes an oracle over another's
 * tokens (or, via `sub`, over user identities). Resource servers opt in per
 * client with `introspection: 'audience'` (access tokens whose `aud` names
 * `clientId`) or `'any'` (any access token); refresh tokens of other clients
 * remain refused under every per-client mode. The deprecated server-wide
 * `introspection: { allowCrossClient: true }` overrides every check.
 *
 * A public client authenticates by `client_id` alone, so it is refused
 * unless `introspection.allowPublicClients` is set — otherwise anyone who
 * knows a public client's id could query its tokens.
 */
import { isArray, isNonEmptyString, isNumber, isObject } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { json } from '../response.js';
import { postEndpoint } from './_endpoint.js';
import { isAccessRevoked, isFamilyRevoked } from '../grants/_issue.js';

const INACTIVE = Object.freeze({ active: false });

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createIntrospectHandler(config) {
  return postEndpoint(config, 'introspection', async (req, client) => {
    if (client.isPublic && config.introspection?.allowPublicClients !== true) {
      // Same answer as an unknown client, so a public client id is not confirmed.
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'invalid client credentials', {
        detail: 'introspection requires a confidential client',
      });
    }

    const token = req.form.token;
    if (!isNonEmptyString(token)) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing token');
    }

    const response =
      (await introspectRefresh(config, token, client)) ?? (await introspectAccess(config, token, client));
    return json(200, response ?? INACTIVE);
  });
}

/**
 * Resolve an opaque refresh token from the store.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {string} token
 * @param {import('../clients.js').Client} client
 * @returns {Promise<Record<string, unknown> | undefined>}
 */
async function introspectRefresh(config, token, client) {
  const record = await config.stores.refresh.get(token);
  if (!record || record.used === true || record.revoked === true || (await isFamilyRevoked(config, record.familyId))) {
    return undefined;
  }
  // Own-token only under every per-client mode, unless the deprecated global switch is on.
  if (!canIntrospectRefresh(config, client, record.clientId)) {
    return undefined;
  }
  return {
    active: true,
    token_type: 'refresh_token',
    client_id: record.clientId,
    sub: record.subject,
    scope: isArray(record.scope) ? record.scope.join(' ') : undefined,
    aud: record.resource,
    iss: config.issuer,
    // RFC 7662 §2.2: NumericDate in seconds. The record keeps no issue
    // time, so `iat` is left out rather than guessed.
    exp: isNumber(record.expiresAt) ? Math.floor(record.expiresAt / 1000) : undefined,
  };
}

/**
 * Verify a JWT access token through the issuer strategy and project its
 * claims onto the RFC 7662 §2.2 response shape.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {string} token
 * @param {import('../clients.js').Client} client
 * @returns {Promise<Record<string, unknown> | undefined>}
 */
async function introspectAccess(config, token, client) {
  const { active, claims } = await config.tokens.introspect(token, { issuer: config.issuer });
  if (!active || !claims) {
    return undefined;
  }
  if (!canIntrospectAccess(config, client, claims)) {
    return undefined;
  }
  // Revoked individually (/revoke), through its parent token, or through its token family.
  if (await isAccessRevoked(config, claims)) {
    return undefined;
  }
  return {
    active: true,
    // A DPoP-bound access token (carries `cnf.jkt`) reads back as `DPoP`,
    // not `Bearer` — the resource server must present a proof for it.
    token_type: isObject(claims.cnf) && isNonEmptyString(claims.cnf.jkt) ? 'DPoP' : 'Bearer',
    scope: isNonEmptyString(claims.scope) ? claims.scope : undefined,
    client_id: claims.client_id,
    sub: claims.sub,
    aud: claims.aud,
    iss: claims.iss,
    exp: claims.exp,
    iat: claims.iat,
    jti: claims.jti,
    cnf: claims.cnf,
    authorization_details: claims.authorization_details,
  };
}

/**
 * Whether `client` may see a refresh token owned by `ownerClientId` — its own
 * always, another client's only when the deprecated server-wide
 * `allowCrossClient` switch is enabled.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @param {unknown} ownerClientId
 * @returns {boolean}
 */
function canIntrospectRefresh(config, client, ownerClientId) {
  if (config.introspection?.allowCrossClient === true) {
    return true;
  }
  return ownerClientId === client.clientId;
}

/**
 * Whether `client` may see an access token carrying `claims`:
 * - deprecated server-wide `allowCrossClient: true` → any token
 * - `client.introspection === 'own'` (default) → own tokens only
 * - `client.introspection === 'audience'` → own tokens, or access tokens whose
 *   `aud` (string or array) includes `client.clientId`
 * - `client.introspection === 'any'` → any access token
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @param {Record<string, unknown>} claims
 * @returns {boolean}
 */
function canIntrospectAccess(config, client, claims) {
  if (config.introspection?.allowCrossClient === true) {
    return true;
  }
  if (claims.client_id === client.clientId) {
    return true;
  }
  if (client.introspection === 'any') {
    return true;
  }
  if (client.introspection === 'audience') {
    return audienceIncludes(claims.aud, client.clientId);
  }
  return false;
}

/**
 * @param {unknown} aud
 * @param {string} clientId
 * @returns {boolean}
 */
function audienceIncludes(aud, clientId) {
  if (isArray(aud)) {
    return aud.includes(clientId);
  }
  // The PASETO issuer joins several resources into one space-delimited `aud`.
  return isNonEmptyString(aud) && aud.split(' ').includes(clientId);
}
