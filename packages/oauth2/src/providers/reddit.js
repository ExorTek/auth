/**
 * Reddit — OAuth 2.0. Confidential clients authenticate with HTTP Basic at
 * the token endpoint, every request needs a unique `User-Agent`, and
 * `duration=permanent` is requested so a refresh token is issued. Identity
 * comes from `GET /api/v1/me` on `oauth.reddit.com`; Reddit does not expose
 * an email through this flow, so `email` is left unset.
 *
 * Pass `userAgent` to send your own `User-Agent` (Reddit asks for one that
 * names your app) instead of the default `exortek-oauth2`.
 *
 * @example
 * import { reddit } from '@exortek/oauth2/providers/reddit';
 * reddit({ clientId, clientSecret });
 */
import { defineProvider, USER_AGENT, subjectId } from './_base.js';
import { isString } from '@exortek/shared/predicates';

import { optionalNonEmptyString } from '../internal/guards.js';

/**
 * @typedef {import('./_base.js').ProviderAppOptions & { userAgent?: string }} RedditOptions
 *   `userAgent` replaces the default `User-Agent` sent to Reddit
 */

/** @type {import('./_base.js').ProviderFactory<RedditOptions>} */
export const reddit = defineProvider((/** @type {RedditOptions} */ options) => {
  const userAgent = optionalNonEmptyString(options.userAgent, 'reddit.userAgent') ?? USER_AGENT;
  return {
    id: 'reddit',
    kind: 'oauth2',
    authorizationEndpoint: 'https://www.reddit.com/api/v1/authorize',
    tokenEndpoint: 'https://www.reddit.com/api/v1/access_token',
    userinfoEndpoint: 'https://oauth.reddit.com/api/v1/me',
    revocationEndpoint: 'https://www.reddit.com/api/v1/revoke_token',
    clientAuth: 'basic',
    defaultScopes: ['identity'],
    // A refresh token is only issued when the authorization is permanent.
    authorizationParams: { duration: 'permanent' },
    // Reddit rejects requests without a unique, descriptive User-Agent.
    tokenHeaders: { 'user-agent': userAgent },
    userinfoHeaders: { 'user-agent': userAgent },
    mapUser: raw =>
      /** @type {import('./_base.js').NormalizedUserFields} */ ({
        sub: subjectId(raw.id),
        name: raw.name,
        picture: (isString(raw.icon_img) ? raw.icon_img.split('?')[0] : undefined) ?? raw.snoovatar_img,
      }),
  };
});
