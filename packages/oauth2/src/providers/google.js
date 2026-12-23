/**
 * Google — OpenID Connect provider.
 *
 * @example
 * import { google } from '@exortek/oauth2/providers/google';
 * google({ clientId, clientSecret, scope: ['email', 'profile'] });
 */
import { defineProvider, mapStandardClaims, OIDC_DEFAULT_SCOPES } from './_base.js';

/** @type {import('./_base.js').ProviderFactory} */
export const google = defineProvider({
  id: 'google',
  kind: 'oidc',
  authorizationEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenEndpoint: 'https://oauth2.googleapis.com/token',
  userinfoEndpoint: 'https://openidconnect.googleapis.com/v1/userinfo',
  revocationEndpoint: 'https://oauth2.googleapis.com/revoke',
  jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
  issuer: 'https://accounts.google.com',
  idTokenAlgs: ['RS256'],
  defaultScopes: OIDC_DEFAULT_SCOPES,
  // `access_type=offline` asks for a refresh token; `prompt=consent`
  // makes Google re-issue one on repeat consent.
  authorizationParams: { access_type: 'offline', prompt: 'consent' },
  mapUser: mapStandardClaims,
});
