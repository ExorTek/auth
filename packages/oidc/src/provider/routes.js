/**
 * Shared route table for the provider's framework adapters. The endpoints a
 * provider actually serves are exactly the ones its discovery document
 * advertises, so the table is derived from `provider.metadata()` — mount only
 * what is announced, at the path the metadata names.
 */
import { pathOf } from '@exortek/shared/http';
import { isNonEmptyString } from '@exortek/shared/predicates';

/**
 * @param {string} path
 * @returns {string}
 */
function stripTrailingSlashes(path) {
  let end = path.length;
  while (end > 0 && path.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === path.length ? path : path.slice(0, end);
}

/**
 * @param {ReturnType<import('./index.js').createProvider>} provider
 * @returns {Record<string, { method: string, path: string, handler: (raw: object) => object | Promise<object> }>}
 */
export function providerRoutes(provider) {
  const meta = provider.metadata();
  /** @type {ReturnType<typeof providerRoutes>} */
  const routes = {};
  // OIDC Discovery §4: the well-known segment follows the issuer's path.
  // Left out when the server mounted it first: that route already answers
  // with this provider's document, and a second route would clash.
  if (!provider._discoveryServedByServer()) {
    routes.discovery = {
      method: 'GET',
      path: `${stripTrailingSlashes(pathOf(meta.issuer))}/.well-known/openid-configuration`,
      handler: provider.discoveryHandler(),
    };
  }
  routes.jwks = { method: 'GET', path: pathOf(meta.jwks_uri), handler: provider.jwksHandler() };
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
