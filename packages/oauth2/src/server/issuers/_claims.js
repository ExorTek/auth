/**
 * What the access-token issuers share: the grant shape, the claims built from
 * it, its audience and token type, and the RFC 9068 type marker.
 */
import { isArray, isNonEmptyString, isObject } from '@exortek/shared/predicates';

export const ACCESS_TOKEN_TYP = 'at+jwt';
export const DEFAULT_ACCESS_TOKEN_TTL = '10m';

/**
 * @typedef {Object} AccessGrant
 * @property {string} subject                   resource owner (or client id for client_credentials) → `sub`
 * @property {string} clientId                  - → `client_id`
 * @property {string[]} [scope]                 - → space-delimited `scope`
 * @property {string | string[]} [audience]     resource indicator(s) (RFC 8707) → `aud`; falls back to `clientId`
 * @property {string} [dpopJkt]                 DPoP key thumbprint → `cnf.jkt` (RFC 9449)
 * @property {Record<string, unknown>} [confirmation]  `cnf` claim when not DPoP-bound (mTLS `x5t#S256`, RFC 8705)
 * @property {Record<string, unknown>} [extra]  additional claims (e.g. `authorization_details`)
 */

/**
 * `client_id`, the extra claims, `scope` and `cnf`.
 *
 * @param {AccessGrant} grant
 * @returns {Record<string, unknown>}
 */
export function buildAccessClaims(grant) {
  /** @type {Record<string, unknown>} */
  const claims = {
    client_id: grant.clientId,
    ...(isObject(grant.extra) ? grant.extra : {}),
  };
  if (isArray(grant.scope) && grant.scope.length > 0) {
    claims.scope = grant.scope.join(' ');
  }
  // Sender-constrain the token: `cnf.jkt` for DPoP (RFC 9449 §6) or
  // `cnf.x5t#S256` for a certificate-bound token (RFC 8705 §3).
  if (isNonEmptyString(grant.dpopJkt)) {
    claims.cnf = { jkt: grant.dpopJkt };
  } else if (isObject(grant.confirmation)) {
    claims.cnf = grant.confirmation;
  }
  return claims;
}

/**
 * @param {AccessGrant} grant
 * @returns {string | string[]}
 */
export function resolveAudience(grant) {
  if (isArray(grant.audience) && grant.audience.length > 0) {
    return grant.audience;
  }
  if (isNonEmptyString(grant.audience)) {
    return grant.audience;
  }
  // No resource indicator: the token is scoped to the requesting client.
  // RFC 9068 still requires an `aud`, so use the client id.
  return grant.clientId;
}

/**
 * DPoP-bound tokens use the DPoP token type; certificate-bound (mTLS) tokens
 * remain Bearer (RFC 8705 §3.1).
 *
 * @param {AccessGrant} grant
 * @returns {'DPoP' | 'Bearer'}
 */
export function tokenTypeFor(grant) {
  return isNonEmptyString(grant.dpopJkt) ? 'DPoP' : 'Bearer';
}
