/**
 * How the relying party authenticates at a provider's token and revocation
 * endpoints.
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

import { postForm } from '../internal/http.js';

/** @typedef {import('../providers/_base.js').ResolvedProvider} ResolvedProvider */

/**
 * POST `params` to a token-type endpoint as this client.
 *
 * @param {ResolvedProvider} provider
 * @param {string} endpoint
 * @param {Record<string, string>} params
 * @param {string} errorCode
 * @returns {Promise<Record<string, unknown>>}
 */
export async function tokenEndpointRequest(provider, endpoint, params, errorCode) {
  const authed = applyClientAuth(provider, params, await clientSecretOf(provider));
  return postForm(endpoint, authed.params, {
    headers: { ...provider.def.tokenHeaders, ...authed.headers },
    errorCode,
  });
}

/**
 * The secret to authenticate with right now: minted by the preset (Apple) or
 * the static one.
 *
 * @param {ResolvedProvider} provider
 * @returns {Promise<string | undefined>}
 */
export async function clientSecretOf(provider) {
  return provider.clientSecretProvider ? provider.clientSecretProvider() : provider.clientSecret;
}

/**
 * Apply client authentication to a set of token-endpoint params. The
 * default is `client_secret_post` (credentials in the body); a provider
 * can declare `clientAuth: 'basic'` to send HTTP Basic instead (some
 * providers, e.g. X/Twitter, require it). `client_id` always rides in
 * the body — providers accept it there regardless of the auth style.
 *
 * @param {ResolvedProvider} provider
 * @param {Record<string,string>} params
 * @param {string} [clientSecret]  from {@link clientSecretOf}; the static one when omitted
 * @returns {{ params: Record<string,string>, headers: Record<string,string> }}
 */
export function applyClientAuth(provider, params, clientSecret = provider.clientSecret) {
  /** @type {Record<string, string>} */
  const out = { ...params, client_id: provider.clientId };
  /** @type {Record<string,string>} */
  const headers = {};
  if (isNonEmptyString(clientSecret)) {
    if (provider.def.clientAuth === 'basic') {
      const creds = Buffer.from(`${formEncode(provider.clientId)}:${formEncode(clientSecret)}`).toString('base64');
      headers.authorization = `Basic ${creds}`;
    } else {
      out.client_secret = clientSecret;
    }
  }
  return { params: out, headers };
}

/**
 * application/x-www-form-urlencoded encoding of a credential (RFC 6749 §2.3.1).
 *
 * @param {string} value
 * @returns {string}
 */
function formEncode(value) {
  return encodeURIComponent(value)
    .replace(/%20/g, '+')
    .replace(/[!'()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}
