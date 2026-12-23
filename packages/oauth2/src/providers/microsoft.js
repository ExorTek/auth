/**
 * Microsoft (Entra ID / Azure AD) — OpenID Connect provider.
 *
 * Pass a `tenant` (the directory id, a GUID) to pin a single directory,
 * or leave the default `common` for the multi-tenant endpoint.
 *
 * @example
 * import { microsoft } from '@exortek/oauth2/providers/microsoft';
 * microsoft({ clientId, clientSecret, tenant: 'common' });
 */
import { createEntraProvider } from './_entra.js';

/**
 * @param {{ clientId: string, clientSecret?: string, tenant?: string, allowedTenants?: string[], scope?: string[], redirectUri?: string, id?: string }} options
 */
export function microsoft(options) {
  return createEntraProvider('microsoft', options);
}
