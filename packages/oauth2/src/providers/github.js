/**
 * GitHub — OAuth 2.0 provider. GitHub has no id_token and no OIDC
 * userinfo; identity comes from `GET /user`, and the verified primary
 * email from a second call to `GET /user/emails` (the email may be
 * private on the profile). Every API call needs a `User-Agent`, and the
 * token endpoint only returns JSON when asked with `Accept`.
 *
 * Pass `userAgent` to send your own `User-Agent` (GitHub asks for one that
 * names your app) instead of the default `exortek-oauth2`.
 *
 * @example
 * import { github } from '@exortek/oauth2/providers/github';
 * github({ clientId, clientSecret });
 */
import { defineProvider, USER_AGENT, subjectId } from './_base.js';
import { isArray, isString } from '@exortek/shared/predicates';

import { optionalNonEmptyString } from '../internal/guards.js';

/**
 * @typedef {import('./_base.js').ProviderAppOptions & { userAgent?: string }} GithubOptions
 *   `userAgent` replaces the default `User-Agent` sent to GitHub
 */

/** @type {import('./_base.js').ProviderFactory<GithubOptions>} */
export const github = defineProvider((/** @type {GithubOptions} */ options) => {
  const userAgent = optionalNonEmptyString(options.userAgent, 'github.userAgent') ?? USER_AGENT;
  return {
    id: 'github',
    kind: 'oauth2',
    authorizationEndpoint: 'https://github.com/login/oauth/authorize',
    tokenEndpoint: 'https://github.com/login/oauth/access_token',
    userinfoEndpoint: 'https://api.github.com/user',
    emailEndpoint: 'https://api.github.com/user/emails',
    defaultScopes: ['read:user', 'user:email'],
    tokenHeaders: { 'user-agent': userAgent, accept: 'application/json' },
    userinfoHeaders: { 'user-agent': userAgent, accept: 'application/vnd.github+json' },
    mapUser: raw => {
      const emails = isArray(raw.emails) ? raw.emails : [];
      const primary = emails.find(e => e && e.primary) ?? emails.find(e => e && e.verified) ?? emails[0];
      return /** @type {import('./_base.js').NormalizedUserFields} */ ({
        sub: subjectId(raw.id),
        email: primary?.email ?? (isString(raw.email) ? raw.email : undefined),
        emailVerified: primary ? primary.verified === true : undefined,
        name: raw.name ?? raw.login,
        picture: raw.avatar_url,
      });
    },
  };
});
