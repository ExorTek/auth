/**
 * Shared route table for the provider's framework adapters. The endpoints a
 * provider actually serves are exactly the ones its discovery document
 * advertises, so the table is derived from `provider.metadata()` — mount only
 * what is announced, at the path the metadata names.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

/**
 * @param {ReturnType<import('./index.js').createProvider>} provider
 * @returns {Record<string, { method: string, path: string, handler: Function }>}
 */
export function providerRoutes(provider) {
  const meta = provider.metadata();
  /** @type {Record<string, { method: string, path: string, handler: Function }>} */
  const routes = {
    discovery: { method: 'GET', path: '/.well-known/openid-configuration', handler: provider.discoveryHandler() },
    jwks: { method: 'GET', path: pathOf(meta.jwks_uri), handler: provider.jwksHandler() },
  };
  if (isNonEmptyString(meta.userinfo_endpoint)) {
    // OIDC Core §5.3.1: the OP MUST support both GET and POST on UserInfo.
    const path = pathOf(meta.userinfo_endpoint);
    const handler = provider.userinfoHandler();
    routes.userinfo = { method: 'GET', path, handler };
    routes.userinfoPost = { method: 'POST', path, handler };
    // The CORS preflight, only when `userinfo.cors` names origins.
    if (provider.userinfoCors === true) {
      routes.userinfoPreflight = { method: 'OPTIONS', path, handler };
    }
  }
  if (isNonEmptyString(meta.end_session_endpoint)) {
    // RP-Initiated Logout §2: the OP MUST support both GET and POST.
    const path = pathOf(meta.end_session_endpoint);
    const handler = provider.endSessionHandler();
    routes.endSession = { method: 'GET', path, handler };
    routes.endSessionPost = { method: 'POST', path, handler };
  }
  if (isNonEmptyString(meta.check_session_iframe)) {
    routes.checkSession = {
      method: 'GET',
      path: pathOf(meta.check_session_iframe),
      handler: provider.checkSessionHandler(),
    };
  }
  return routes;
}

/**
 * The path portion of an advertised endpoint URL (absolute or already a path).
 *
 * @param {unknown} url
 * @returns {string}
 */
export function pathOf(url) {
  if (!isNonEmptyString(url)) {
    return '/';
  }
  try {
    return new URL(url).pathname;
  } catch {
    return url.startsWith('/') ? url : `/${url}`;
  }
}
