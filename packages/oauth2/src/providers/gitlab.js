/**
 * GitLab — OpenID Connect provider (gitlab.com). For a self-managed GitLab
 * instance, build one with `defineProvider({ issuer:
 * 'https://gitlab.example.com', discover: true, … })` — the endpoints are
 * the same shape under your host.
 *
 * @example
 * import { gitlab } from '@exortek/oauth2/providers/gitlab';
 * gitlab({ clientId, clientSecret });
 */
import { defineProvider, mapStandardClaims, OIDC_DEFAULT_SCOPES } from './_base.js';

/** @type {import('./_base.js').ProviderFactory} */
export const gitlab = defineProvider({
  id: 'gitlab',
  kind: 'oidc',
  authorizationEndpoint: 'https://gitlab.com/oauth/authorize',
  tokenEndpoint: 'https://gitlab.com/oauth/token',
  userinfoEndpoint: 'https://gitlab.com/oauth/userinfo',
  revocationEndpoint: 'https://gitlab.com/oauth/revoke',
  jwksUri: 'https://gitlab.com/oauth/discovery/keys',
  issuer: 'https://gitlab.com',
  idTokenAlgs: ['RS256'],
  defaultScopes: OIDC_DEFAULT_SCOPES,
  mapUser: mapStandardClaims,
});
