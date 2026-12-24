/**
 * X (Twitter) — OAuth 2.0 provider. PKCE (S256) is mandatory and the
 * confidential client authenticates with HTTP Basic at the token
 * endpoint. Identity comes from `GET /2/users/me`; X does not expose
 * email through this flow, so `email` is left unset. `offline.access`
 * is requested so a refresh token is issued.
 *
 * @example
 * import { twitter } from '@exortek/oauth2/providers/twitter';
 * twitter({ clientId, clientSecret });
 */
import { defineProvider, subjectId } from './_base.js';

/** @type {import('./_base.js').ProviderFactory} */
export const twitter = defineProvider({
  id: 'twitter',
  kind: 'oauth2',
  // X migrated the authorize URL to the x.com domain (twitter.com still
  // 302s there, but bind to the canonical host). Token + API are api.x.com.
  authorizationEndpoint: 'https://x.com/i/oauth2/authorize',
  tokenEndpoint: 'https://api.x.com/2/oauth2/token',
  // Confidential clients authenticate with HTTP Basic (`clientAuth` below).
  // https://docs.x.com/resources/fundamentals/authentication/oauth-2-0/user-access-token (Step 6: POST oauth2/revoke)
  revocationEndpoint: 'https://api.x.com/2/oauth2/revoke',
  userinfoEndpoint: 'https://api.x.com/2/users/me?user.fields=profile_image_url,name,username',
  clientAuth: 'basic',
  defaultScopes: ['users.read', 'tweet.read', 'offline.access'],
  mapUser: raw => {
    const data = /** @type {Record<string, any>} */ (raw?.data ?? {});
    return {
      // `undefined` when X sent no id; the callback refuses that login.
      sub: /** @type {string} */ (subjectId(data.id)),
      name: data.name,
      picture: data.profile_image_url,
    };
  },
});
