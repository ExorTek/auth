/**
 * Microsoft Entra ID (Azure AD) shared builder — backs both the
 * `microsoft` and `azure` presets, which target the same v2 endpoints.
 *
 * A concrete `tenant` (the directory's GUID) pins the issuer exactly. Entra
 * always puts the GUID, lower case, in the id_token issuer, so a verified
 * domain cannot be matched against it and is refused.
 * For the multi-tenant keywords (`common` / `organizations` /
 * `consumers`) the id_token issuer is directory-specific, so the issuer
 * is validated with a pattern that still requires a genuine Microsoft
 * login issuer — never left unchecked.
 */
import { isArray } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
import { invalidArgument } from '../internal/guards.js';
import { defineProvider, OIDC_DEFAULT_SCOPES } from './_base.js';

const MULTI_TENANT = new Set(['common', 'organizations', 'consumers']);
const TENANT_ISSUER = /^https:\/\/login\.microsoftonline\.com\/[0-9a-f-]{36}\/v2\.0$/i;
const TENANT_GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The endpoint base and issuer check, which depend only on the tenant.
 *
 * @param {string} tenant
 * @returns {{ base: string, issuer: string | ((claimed: string) => boolean) }}
 */
function tenantConfig(tenant) {
  if (MULTI_TENANT.has(tenant)) {
    return {
      base: `https://login.microsoftonline.com/${tenant}`,
      issuer: (/** @type {string} */ claimed) => TENANT_ISSUER.test(claimed),
    };
  }
  if (typeof tenant !== 'string' || !TENANT_GUID.test(tenant)) {
    throw invalidArgument(
      `tenant ${JSON.stringify(tenant)}: pass the directory (tenant) id as a GUID, or common / organizations / ` +
        'consumers; a domain cannot be matched against the id_token issuer',
    );
  }
  const base = `https://login.microsoftonline.com/${tenant.toLowerCase()}`;
  return { base, issuer: `${base}/v2.0` };
}

/**
 * @param {string} id
 * @param {EntraOptions} options
 *
 * @typedef {import('./_base.js').ProviderAppOptions & { tenant?: string, allowedTenants?: string[] }} EntraOptions
 */
export function createEntraProvider(id, options = /** @type {EntraOptions} */ ({})) {
  return defineProvider(/** @param {EntraOptions} appOptions */ appOptions => entraDefinition(id, appOptions))(options);
}

/**
 * @param {string} id
 * @param {{ tenant?: string, allowedTenants?: string[] }} options
 * @returns {import('./_base.js').ProviderDefinition}
 */
function entraDefinition(id, { tenant = 'common', allowedTenants }) {
  const allowed = isArray(allowedTenants) ? allowedTenants.map(t => String(t).toLowerCase()) : undefined;
  const { base, issuer } = tenantConfig(tenant);

  return {
    id,
    kind: 'oidc',
    authorizationEndpoint: `${base}/oauth2/v2.0/authorize`,
    tokenEndpoint: `${base}/oauth2/v2.0/token`,
    jwksUri: `${base}/discovery/v2.0/keys`,
    userinfoEndpoint: 'https://graph.microsoft.com/oidc/userinfo',
    issuer,
    idTokenAlgs: ['RS256'],
    defaultScopes: OIDC_DEFAULT_SCOPES,
    mapUser: (raw, claims) => {
      // The multi-tenant issuer check only proves "some Microsoft tenant":
      // tie it to the token's own `tid`, and let the app pin tenants.
      const tid = claims?.tid;
      if (claims && (typeof tid !== 'string' || claims.iss !== `https://login.microsoftonline.com/${tid}/v2.0`)) {
        throw new OAuth2Error(ErrorCode.ID_TOKEN_INVALID, 'the id_token issuer does not match its tid claim');
      }
      if (allowed && !allowed.includes(String(tid).toLowerCase())) {
        throw new OAuth2Error(ErrorCode.ID_TOKEN_INVALID, `tenant ${tid} is not in allowedTenants`);
      }
      // Entra's `email` is tenant-admin controlled; only `xms_edov` says the
      // domain owner verified it. Never trust a provider-less flag.
      const edov = claims?.xms_edov;
      return /** @type {import('./_base.js').NormalizedUserFields} */ ({
        sub: raw.sub,
        email: raw.email,
        emailVerified: edov === true || edov === 1 || edov === '1' || edov === 'true',
        tenantId: tid,
        name: raw.name,
        picture: raw.picture,
      });
    },
  };
}
