/**
 * How the relying party authenticates at a provider's token and revocation
 * endpoints.
 */
import { isArray, isNonEmptyString, isString } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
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
  const body = await postForm(endpoint, authed.params, {
    headers: { ...provider.def.tokenHeaders, ...authed.headers },
    errorCode,
  });
  // The token, refresh and revocation endpoints answer with a JSON object.
  if (isArray(body)) {
    throw new OAuth2Error(errorCode, `${provider.id} answered with a JSON array, not an object`);
  }
  return body;
}

// An RFC 6749 §5.2 `error` code: printable ASCII without `"` and `\`.
const ERROR_CODE = /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/;

/**
 * A 2xx status does not make an answer a success: some providers (GitHub)
 * report a bad, expired or replayed code or refresh token with `200` and an
 * `error` member.
 *
 * @param {ResolvedProvider} provider
 * @param {Record<string, unknown>} body
 * @param {string} what  the endpoint, for the message
 */
export function assertNoErrorMember(provider, body, what) {
  if (body.error !== undefined) {
    const { error, error_description } = body;
    const quoted = isString(error) && ERROR_CODE.test(error) ? `: ${error}` : '';
    throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, `${provider.id} ${what} returned an error${quoted}`, {
      details: { error, error_description },
    });
  }
}

/**
 * A usable token response: no `error`, an `access_token` (RFC 6749 §5.1
 * makes it REQUIRED), and a `token_type` this client understands. Only
 * bearer tokens are sent on (RFC 6749 §7.1: a client MUST NOT use a token
 * whose type it does not understand), so a DPoP- or MAC-bound token is
 * refused rather than presented as a bearer token. Several providers omit
 * `token_type`; such a token is taken as bearer and the caller is told.
 *
 * @param {ResolvedProvider} provider
 * @param {Record<string, unknown>} tokens
 * @returns {{ typeMissing: boolean }}
 */
export function assertTokenResponse(provider, tokens) {
  assertNoErrorMember(provider, tokens, 'token endpoint');
  if (!isNonEmptyString(tokens.access_token)) {
    throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, `${provider.id} token endpoint returned no access_token`);
  }
  const type = tokens.token_type;
  if (type === undefined) {
    return { typeMissing: true };
  }
  if (!isString(type) || type.toLowerCase() !== 'bearer') {
    throw new OAuth2Error(
      ErrorCode.TOKEN_EXCHANGE_FAILED,
      `${provider.id} token endpoint returned a token of type ${JSON.stringify(type)}; only bearer tokens are supported`,
    );
  }
  return { typeMissing: false };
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
