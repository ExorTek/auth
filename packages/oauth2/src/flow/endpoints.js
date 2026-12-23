/**
 * Where a provider's endpoints are: from the preset, or from discovery.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';
import { createRemoteJWKS } from '@exortek/jwks';

import { discover } from '../internal/discovery.js';
import { invalidArgument } from '../internal/guards.js';
import { isLoopbackHost } from '../internal/redirect-uri.js';

/** @typedef {import('../providers/_base.js').ResolvedProvider} ResolvedProvider */

/**
 * @typedef {Object} ResolvedEndpoints
 * @property {string} authorizationEndpoint
 * @property {string} tokenEndpoint
 * @property {string} [userinfoEndpoint]
 * @property {string} [jwksUri]
 * @property {string} [revocationEndpoint]
 * @property {string | ((claimed: string) => boolean)} [issuer]   exact string, or a validator (multi-tenant)
 * @property {boolean} [issParameterSupported]   the AS returns the RFC 9207 `iss` on the authz response
 */

/**
 * Resolve the endpoint set — from discovery when `def.discover`, otherwise
 * from the static preset. Explicit preset endpoints always win over
 * discovered ones. A static set is resolved once; a discovered one follows
 * the discovery cache, so an endpoint the issuer moves is picked up once the
 * cached document expires (24 h by default), without a restart.
 *
 * @param {ResolvedProvider} provider
 * @returns {Promise<ResolvedEndpoints>}
 */
export async function resolveEndpoints(provider) {
  if (provider._endpoints && !provider.def.discover) {
    return provider._endpoints;
  }
  const { def } = provider;

  /** @type {ResolvedEndpoints} */
  let ep;
  if (def.discover) {
    if (!isNonEmptyString(def.issuer)) {
      throw invalidArgument(`provider ${provider.id} sets discover but has no issuer`);
    }
    const d = await discover(def.issuer);
    ep = {
      authorizationEndpoint: def.authorizationEndpoint ?? d.authorizationEndpoint,
      tokenEndpoint: def.tokenEndpoint ?? d.tokenEndpoint,
      userinfoEndpoint: def.userinfoEndpoint ?? d.userinfoEndpoint,
      jwksUri: def.jwksUri ?? d.jwksUri,
      revocationEndpoint: def.revocationEndpoint ?? d.revocationEndpoint,
      issuer: def.issuer,
      // The AS told us (via discovery) whether it returns the RFC 9207 `iss`.
      issParameterSupported: def.requireIssParam === true || d.issParameterSupported === true,
    };
  } else {
    if (!isNonEmptyString(def.authorizationEndpoint) || !isNonEmptyString(def.tokenEndpoint)) {
      throw invalidArgument(`provider ${provider.id} is missing its endpoints`);
    }
    ep = {
      authorizationEndpoint: def.authorizationEndpoint,
      tokenEndpoint: def.tokenEndpoint,
      userinfoEndpoint: def.userinfoEndpoint,
      jwksUri: def.jwksUri,
      revocationEndpoint: def.revocationEndpoint,
      issuer: def.issuer,
      // A hardcoded preset opts in when it is known to return RFC 9207 `iss`.
      issParameterSupported: def.requireIssParam === true,
    };
  }

  if (provider.kind === 'oidc' && isNonEmptyString(ep.jwksUri)) {
    // Built here, so a jwks_uri the resolver refuses fails at authorize,
    // before the user is sent to the provider. One resolver per jwks_uri:
    // its TTL cache and kid-miss refetch survive key rotation.
    if (!provider._jwks || provider._jwksUri !== ep.jwksUri) {
      provider._jwks = jwksResolver(provider, ep.jwksUri);
      provider._jwksUri = ep.jwksUri;
    }
  }
  provider._endpoints = ep;
  return ep;
}

/**
 * The id_token key resolver. An http `jwks_uri` on a loopback host is
 * accepted, as discovery accepts it, so a local OP works without options;
 * the provider's `jwksOptions` can still override that.
 *
 * @param {ResolvedProvider} provider
 * @param {string} jwksUri
 */
function jwksResolver(provider, jwksUri) {
  let loopbackHttp = false;
  try {
    const url = new URL(jwksUri);
    loopbackHttp = url.protocol === 'http:' && isLoopbackHost(url.hostname);
  } catch {
    // createRemoteJWKS reports the invalid URL below.
  }
  try {
    return createRemoteJWKS(jwksUri, { allowInsecure: loopbackHttp, ...provider.def.jwksOptions });
  } catch (err) {
    throw invalidArgument(`provider ${provider.id} has a jwks_uri the key resolver refuses`, { cause: err });
  }
}
