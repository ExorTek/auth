/**
 * Shared token-response assembly for the grant handlers. Mints the access
 * token through the configured issuer strategy and, when the grant is
 * allowed a refresh token, a fresh opaque refresh token bound to a token
 * family (RFC 9700 §4.14 rotation + reuse detection). The authorization-
 * code grant starts a new family; the refresh grant rotates within the
 * existing one.
 */
import { isArray, isFunction, isNonEmptyString } from '@exortek/shared/predicates';

import { randomToken } from '../../internal/state.js';

/**
 * @typedef {import('../issuers/_claims.js').AccessGrant & {
 *   scope: string[],
 *   resource?: string | string[],
 * }} GrantSubject  `resource` is what was bound for a refresh family
 */

/**
 * Mint the access token and build the RFC 6749 §5.1 token response body.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {GrantSubject} grant
 * @returns {Promise<Record<string, unknown>>}
 */
export async function buildAccessResponse(config, grant) {
  const issued = await config.tokens.issue(
    {
      subject: grant.subject,
      clientId: grant.clientId,
      scope: grant.scope,
      audience: grant.audience,
      dpopJkt: grant.dpopJkt,
      confirmation: grant.confirmation,
      extra: grant.extra,
    },
    { issuer: config.issuer },
  );

  /** @type {Record<string, unknown>} */
  const body = {
    access_token: issued.accessToken,
    token_type: issued.tokenType,
    expires_in: issued.expiresIn,
  };
  if (isArray(grant.scope) && grant.scope.length > 0) {
    body.scope = grant.scope.join(' ');
  }
  return body;
}

/**
 * Access-token claim carrying the token family (the authorization grant it
 * descends from), so revoking the family also deactivates its access tokens.
 */
export const FAMILY_CLAIM = 'fid';

/**
 * Access-token claim carrying the parent token's `jti` when a token is
 * minted by token exchange from a subject token that has no `fid`, so
 * revoking the parent also deactivates the derived token.
 */
export const PARENT_CLAIM = 'pjti';

/**
 * Extra access-token claims for a token that belongs to a family.
 *
 * @param {string | undefined} familyId
 * @param {Record<string, unknown>} [extra]
 * @returns {Record<string, unknown> | undefined}
 */
export function withFamilyClaim(familyId, extra) {
  if (!isNonEmptyString(familyId)) {
    return extra;
  }
  return { ...extra, [FAMILY_CLAIM]: familyId };
}

/**
 * Extra access-token claims linking an exchanged token to the nearest
 * revocable ancestor of its subject token: its family (`fid`) if it belongs
 * to one, otherwise its `jti` (falling back to its own `pjti`) as `pjti`.
 *
 * @param {Record<string, any>} claims
 * @param {Record<string, unknown>} [extra]
 * @returns {Record<string, unknown> | undefined}
 */
export function withAncestorClaim(claims, extra) {
  if (isNonEmptyString(claims[FAMILY_CLAIM])) {
    return withFamilyClaim(claims[FAMILY_CLAIM], extra);
  }
  const parent = isNonEmptyString(claims.jti)
    ? claims.jti
    : isNonEmptyString(claims[PARENT_CLAIM])
      ? claims[PARENT_CLAIM]
      : undefined;
  if (!isNonEmptyString(parent)) {
    return extra;
  }
  return { ...extra, [PARENT_CLAIM]: parent };
}

/**
 * Burn a token family: revoke its refresh tokens AND deny-list the family
 * id, so access tokens already minted for it read back inactive at
 * `/introspect`. The deny-list entry lives as long as a refresh token could
 * (an access token never outlives the grant it came from).
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {string} familyId
 * @returns {Promise<void>}
 */
export async function revokeFamilyTokens(config, familyId) {
  // Marker first: a rotation or a first refresh-token mint that is in flight
  // while the members are walked is still covered by it.
  await config.stores.revocation.revoke(`fid:${familyId}`, config.refreshTokenTtlMs);
  await config.stores.refresh.revokeFamily(familyId, config.refreshTokenTtlMs);
}

/**
 * Whether the token family was burned (reuse detection, code replay, /revoke).
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {unknown} familyId
 * @returns {Promise<boolean>}
 */
export async function isFamilyRevoked(config, familyId) {
  return isNonEmptyString(familyId) && (await config.stores.revocation.isRevoked(`fid:${familyId}`)) === true;
}

/**
 * Whether an access token's `jti`, parent `jti` (`pjti`), or family (`fid`)
 * has been revoked.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {Record<string, any>} claims
 * @returns {Promise<boolean>}
 */
export async function isAccessRevoked(config, claims) {
  /** @type {string[]} */
  const keys = [];
  if (isNonEmptyString(claims.jti)) {
    keys.push(`jti:${claims.jti}`);
  }
  if (isNonEmptyString(claims[FAMILY_CLAIM])) {
    keys.push(`fid:${claims[FAMILY_CLAIM]}`);
  }
  if (isNonEmptyString(claims[PARENT_CLAIM])) {
    keys.push(`jti:${claims[PARENT_CLAIM]}`);
  }
  if (keys.length === 0) {
    return false;
  }
  const { revocation } = config.stores;
  if (isFunction(revocation.isAnyRevoked)) {
    return (await revocation.isAnyRevoked(keys)) === true;
  }
  for (const key of keys) {
    if ((await revocation.isRevoked(key)) === true) {
      return true;
    }
  }
  return false;
}

/**
 * Whether this client+server pair issues refresh tokens for the grant.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @returns {boolean}
 */
export function refreshAllowed(config, client) {
  return config.grantTypes.includes('refresh_token') && client.grantTypes.includes('refresh_token');
}

/**
 * Mint and attach an OIDC `id_token` to the response body when the server
 * is an OpenID Provider (`oidc` configured) AND the grant carried the
 * `openid` scope. A no-op otherwise, so a plain OAuth 2.1 AS is unaffected.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {Record<string, unknown>} body            the token response being assembled (mutated on issue)
 * @param {{ subject: string, clientId: string, scope: string[], nonce?: string, authTime?: number, acr?: string, amr?: string[], sid?: string }} grant
 * @returns {Promise<void>}
 */
export async function maybeIssueIdToken(config, body, grant) {
  if (!config.idTokenSigner || !isArray(grant.scope) || !grant.scope.includes('openid')) {
    return;
  }
  body.id_token = await config.idTokenSigner.sign({
    subject: grant.subject,
    clientId: grant.clientId,
    issuer: config.issuer,
    nonce: grant.nonce,
    authTime: grant.authTime,
    acr: grant.acr,
    amr: grant.amr,
    sid: grant.sid,
    accessToken: isNonEmptyString(body.access_token) ? body.access_token : undefined,
  });
}

/**
 * Create and persist a new refresh token. `familyId` is supplied to keep
 * a rotation within its family, or omitted to start a new one.
 *
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {GrantSubject & { familyId?: string, authorizationDetails?: unknown }} grant
 * @returns {Promise<string>} the opaque refresh token
 */
export async function mintRefreshToken(config, grant) {
  const token = randomToken();
  const familyId = isNonEmptyString(grant.familyId) ? grant.familyId : randomToken();
  await config.stores.refresh.save({
    token,
    familyId,
    clientId: grant.clientId,
    scope: grant.scope,
    subject: grant.subject,
    resource: grant.resource,
    dpopJkt: grant.dpopJkt,
    authorizationDetails: grant.authorizationDetails,
    expiresAt: Date.now() + config.refreshTokenTtlMs,
  });
  return token;
}
