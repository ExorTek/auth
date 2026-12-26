/**
 * The authorization request: URL, flow session and every binding value the
 * callback will check.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

import { createPkcePair } from '../internal/pkce.js';
import { randomState, randomNonce } from '../internal/state.js';
import { WarningCode } from '../providers/_base.js';
import { resolveEndpoints } from './endpoints.js';
import { resolveScopes } from './scopes.js';
import { invalidArgument } from '../internal/guards.js';

/**
 * @typedef {import('../providers/_base.js').ResolvedProvider} ResolvedProvider
 * @typedef {import('../providers/_base.js').Warning} Warning
 */

const RESERVED_AUTHORIZATION_PARAMS = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'state',
  'nonce',
  'scope',
  'code_challenge',
  'code_challenge_method',
  // The preset picks the response mode: `callbackMethod()` reads it from
  // there, and the callback only understands `query` and `form_post`.
  'response_mode',
]);

/**
 * Build the authorization-request URL and the flow session.
 *
 * @param {ResolvedProvider} provider
 * @param {{ redirectUri: string, scope?: string[], sessionBinding?: string, params?: Record<string,string>, jwksOptions?: object }} opts
 * @returns {Promise<{ url: string, session: import('../internal/session.js').FlowSession, warnings: Warning[] }>}
 */
export async function buildAuthorization(provider, opts) {
  const ep = await resolveEndpoints(provider);
  /** @type {Warning[]} */
  const warnings = [];

  const state = randomState();
  const requestedScope = resolveScopes(provider, opts.scope);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: provider.clientId,
    redirect_uri: opts.redirectUri,
    state,
    scope: requestedScope.join(' '),
  });

  /** @type {import('../internal/session.js').FlowSession} */
  const session = { provider: provider.id, state, createdAt: Date.now(), requestedScope };

  // PKCE S256 always, unless the provider genuinely rejects
  // it, in which case we degrade loudly.
  if (provider.def.supportsPkce === false) {
    warnings.push({
      code: WarningCode.PKCE_UNSUPPORTED,
      message: `${provider.id} does not support PKCE; relying on state + exact redirect_uri`,
    });
  } else {
    const pkce = createPkcePair();
    params.set('code_challenge', pkce.codeChallenge);
    params.set('code_challenge_method', pkce.codeChallengeMethod);
    session.codeVerifier = pkce.codeVerifier;
  }

  // OIDC replay nonce.
  if (provider.kind === 'oidc') {
    const nonce = randomNonce();
    params.set('nonce', nonce);
    session.nonce = nonce;
  }

  // bind to the initiating user's session when supplied.
  if (isNonEmptyString(opts.sessionBinding)) {
    session.sessionBinding = opts.sessionBinding;
  }

  for (const [k, v] of Object.entries(provider.def.authorizationParams ?? {})) {
    params.set(k, v);
  }
  for (const [k, v] of Object.entries(opts.params ?? {})) {
    if (RESERVED_AUTHORIZATION_PARAMS.has(k)) {
      // These carry the flow's security bindings — overriding `state`,
      // `nonce`, `redirect_uri` or the PKCE challenge from caller input
      // would silently detach the request from the session that checks it.
      throw invalidArgument(`authorize params must not set ${JSON.stringify(k)}; it is managed by the flow`);
    }
    params.set(k, v);
  }

  return { url: authorizationUrl(ep.authorizationEndpoint, params), session, warnings };
}

/**
 * The endpoint with the request parameters added. RFC 6749 §3.1 lets the
 * endpoint carry a query of its own (Azure AD B2C puts the policy there),
 * which is kept; a flow parameter replaces one of the same name in it. A
 * fragment is not allowed there and would swallow the parameters.
 *
 * @param {string} endpoint
 * @param {URLSearchParams} params
 * @returns {string}
 */
function authorizationUrl(endpoint, params) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw invalidArgument(`authorization endpoint ${JSON.stringify(endpoint)} is not a valid URL`);
  }
  if (url.hash !== '' || endpoint.includes('#')) {
    throw invalidArgument('the authorization endpoint must not have a fragment');
  }
  for (const [k, v] of params) {
    url.searchParams.set(k, v);
  }
  return url.toString();
}
