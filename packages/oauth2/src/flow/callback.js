/**
 * The callback: validate it against the flow session, exchange the code,
 * verify the id_token (OIDC), then resolve and normalize the user. Every
 * control here is on by default with no off-switch.
 */
import { timingSafeEqualString } from '@exortek/shared/timing-safe';
import { isArray, isFunction, isNonEmptyString, isObject, isString } from '@exortek/shared/predicates';
import { createRemoteJWKS } from '@exortek/jwks';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
import { getJson } from '../internal/http.js';
import { verifyIdToken, DEFAULT_ID_TOKEN_ALGS } from '../internal/id-token.js';
import { WarningCode } from '../providers/_base.js';
import { resolveEndpoints } from './endpoints.js';
import { resolveScopes, narrowedScopes } from './scopes.js';
import { tokenEndpointRequest } from './client-auth.js';
import { invalidArgument } from '../internal/guards.js';

/**
 * @typedef {import('../providers/_base.js').ResolvedProvider} ResolvedProvider
 * @typedef {import('../providers/_base.js').Warning} Warning
 * @typedef {import('../providers/_base.js').NormalizedUser} NormalizedUser
 * @typedef {import('./endpoints.js').ResolvedEndpoints} ResolvedEndpoints
 * @typedef {import('../internal/session.js').FlowSession} FlowSession
 *
 * @typedef {Object} CallbackResult
 * @property {Record<string, unknown>} tokens  the token endpoint response
 * @property {import('../providers/_base.js').NormalizedUser} user
 * @property {import('../providers/_base.js').Warning[]} warnings
 * @property {Record<string, unknown> | undefined} idTokenClaims  the verified id_token payload (OIDC only)
 * @property {Record<string, unknown> | undefined} userinfo  the userinfo endpoint response as received, when it was called
 *
 * @typedef {Object} CallbackOptions
 * @property {string} redirectUri
 * @property {Record<string, unknown>} query
 * @property {FlowSession} session
 * @property {string} [sessionBinding]
 * @property {string|number} [clockTolerance]
 * @property {'omit'|'warn'|'reject'} [unverifiedEmail]
 */

/**
 * Validate the callback, exchange the code, verify the id_token (OIDC),
 * resolve and normalize the user.
 *
 * @param {ResolvedProvider} provider
 * @param {CallbackOptions} opts
 * @returns {Promise<CallbackResult>}
 */
export async function handleCallback(provider, opts) {
  const { query, session } = opts;
  validateSession(provider, opts);
  const ep = await resolveEndpoints(provider);
  validateResponse(provider, ep, query);

  const tokens = await exchangeCode(provider, ep, opts);
  /** @type {Warning[]} */
  const warnings = [];
  warnNarrowedScope(warnings, provider, session, tokens);

  const idTokenClaims = provider.kind === 'oidc' ? await verifyIdentity(provider, ep, tokens, opts) : undefined;
  const { raw, userinfo } = await fetchProfile(provider, ep, tokens, idTokenClaims, warnings);
  const user = resolveUser(provider, raw, idTokenClaims, opts, warnings);
  return { tokens, user, warnings, idTokenClaims, userinfo };
}

/**
 * The callback must belong to this flow, this provider and this browser
 * before anything in it is interpreted.
 *
 * @param {ResolvedProvider} provider
 * @param {CallbackOptions} opts
 */
function validateSession(provider, opts) {
  const { query, session } = opts;
  if (!isObject(session) || !isNonEmptyString(session.state)) {
    throw new OAuth2Error(ErrorCode.MISSING_STATE, 'callback has no flow session to validate against');
  }

  // COAT — the session must belong to the provider whose
  // callback this is.
  if (session.provider !== provider.id) {
    throw new OAuth2Error(
      ErrorCode.CONTEXT_MISMATCH,
      `flow session was started for ${session.provider}, not ${provider.id}`,
    );
  }

  // CSRF: state generated and verified, constant-time.
  if (!isNonEmptyString(query.state) || !timingSafeEqualString(query.state, session.state)) {
    throw new OAuth2Error(ErrorCode.STATE_MISMATCH, 'callback `state` does not match the flow session');
  }

  // The same browser that started the flow must finish it. Checked before
  // the callback's own content is read: in store mode `state` alone finds
  // the flow, and it travels in a URL anyone can hand on.
  assertSessionBinding(session, opts.sessionBinding);

  // The provider bounced back an error, not a code. Only interpreted once
  // the callback is proven to belong to this flow and this browser, so a
  // forged cross-site link cannot plant text in the victim's error; the
  // free-text description stays in `details`, out of `message`.
  if (isNonEmptyString(query.error)) {
    throw new OAuth2Error(ErrorCode.PROVIDER_ERROR, `${provider.id} returned ${query.error}`, {
      details: { error: query.error, error_description: query.error_description },
    });
  }
}

/**
 * The flow session, when it was bound to a browser, must come back with
 * that browser's binding. Compared in constant time.
 *
 * @param {FlowSession} session
 * @param {unknown} sessionBinding  the binding the callback request carried
 */
export function assertSessionBinding(session, sessionBinding) {
  if (session.sessionBinding === undefined) {
    return;
  }
  if (!isNonEmptyString(sessionBinding) || !timingSafeEqualString(sessionBinding, String(session.sessionBinding))) {
    throw new OAuth2Error(ErrorCode.SESSION_MISMATCH, 'callback session binding does not match the flow session');
  }
}

/**
 * The response's own claims: issuer (mix-up defence) and code.
 *
 * @param {ResolvedProvider} provider
 * @param {ResolvedEndpoints} ep
 * @param {Record<string, unknown>} query
 */
function validateResponse(provider, ep, query) {
  // RFC 9207 `iss` response param. When the provider advertises that it
  // returns `iss` (discovery `authorization_response_iss_parameter_supported`,
  // or a preset opt-in), its ABSENCE is rejected — otherwise an attacker could
  // strip `iss` to skip the mix-up check. Providers that never send `iss`
  // (plain OAuth2 presets) stay protected by the per-provider callback route,
  // the `state`/session binding, and — for OIDC — the id_token `iss` check.
  if (ep.issParameterSupported === true && !isNonEmptyString(query.iss)) {
    throw new OAuth2Error(
      ErrorCode.ISSUER_MISMATCH,
      `${provider.id} advertises the iss response parameter but the callback omitted it`,
    );
  }

  // An exact string is compared directly; a multi-tenant validator function
  // (Entra common/organizations/consumers) is RUN against the claimed iss —
  // skipping it would leave exactly the tenants that most need the check
  // unprotected.
  if (query.iss !== undefined) {
    const expected = provider.def.expectedIssuer ?? ep.issuer;
    const matches = isFunction(expected)
      ? expected(/** @type {string} */ (query.iss))
      : !isNonEmptyString(expected) || query.iss === expected;
    if (!matches) {
      throw new OAuth2Error(ErrorCode.ISSUER_MISMATCH, `callback iss ${JSON.stringify(query.iss)} does not match`);
    }
  }

  if (!isNonEmptyString(query.code)) {
    throw new OAuth2Error(ErrorCode.PROVIDER_ERROR, `${provider.id} callback is missing the authorization code`);
  }
}

/**
 * @param {ResolvedProvider} provider
 * @param {ResolvedEndpoints} ep
 * @param {CallbackOptions} opts
 * @returns {Promise<Record<string, unknown>>} the token response
 */
async function exchangeCode(provider, ep, { query, session, redirectUri }) {
  // token exchange replays the exact redirect_uri.
  /** @type {Record<string, string>} */
  const params = {
    grant_type: 'authorization_code',
    code: /** @type {string} */ (query.code),
    redirect_uri: redirectUri,
  };
  if (session.codeVerifier) {
    params.code_verifier = session.codeVerifier;
  }
  const tokens = await tokenEndpointRequest(provider, ep.tokenEndpoint, params, ErrorCode.TOKEN_EXCHANGE_FAILED);
  assertTokenResponse(provider, tokens);
  return tokens;
}

// An RFC 6749 §5.2 `error` code: printable ASCII without `"` and `\`.
const ERROR_CODE = /^[\x20\x21\x23-\x5B\x5D-\x7E]{1,64}$/;

/**
 * A 2xx status does not make a token response usable: some providers
 * (GitHub) answer a bad, expired or replayed code with `200` and an `error`
 * member. A response that carries `error`, or no `access_token` (RFC 6749
 * §5.1 makes it REQUIRED), ends the login here, before any profile or
 * subject is derived from it.
 *
 * @param {ResolvedProvider} provider
 * @param {Record<string, unknown>} tokens
 */
function assertTokenResponse(provider, tokens) {
  if (tokens.error !== undefined) {
    const { error, error_description } = tokens;
    const quoted = isString(error) && ERROR_CODE.test(error) ? `: ${error}` : '';
    throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, `${provider.id} token endpoint returned an error${quoted}`, {
      details: { error, error_description },
    });
  }
  if (!isNonEmptyString(tokens.access_token)) {
    throw new OAuth2Error(ErrorCode.TOKEN_EXCHANGE_FAILED, `${provider.id} token endpoint returned no access_token`);
  }
}

/**
 * Granted scope narrower than requested → warn, not fail. Compared against
 * the scopes THIS flow actually requested (carried on the session), not the
 * provider defaults — a caller that widened or narrowed the request
 * per-authorize would otherwise get a bogus warning (or none at all).
 *
 * @param {Warning[]} warnings
 * @param {ResolvedProvider} provider
 * @param {FlowSession} session
 * @param {Record<string, unknown>} tokens
 */
function warnNarrowedScope(warnings, provider, session, tokens) {
  const requested = isArray(session.requestedScope) ? session.requestedScope : resolveScopes(provider, undefined);
  const narrowed = narrowedScopes(requested, tokens.scope);
  if (narrowed.length > 0) {
    warnings.push({ code: WarningCode.SCOPE_NARROWED, message: `provider did not grant: ${narrowed.join(' ')}` });
  }
}

/**
 * OIDC id_token verification.
 *
 * @param {ResolvedProvider} provider
 * @param {ResolvedEndpoints} ep
 * @param {Record<string, unknown>} tokens
 * @param {CallbackOptions} opts
 * @returns {Promise<Record<string, unknown>>} the verified claims
 */
async function verifyIdentity(provider, ep, tokens, { query, session, clockTolerance }) {
  if (!isNonEmptyString(tokens.id_token)) {
    throw new OAuth2Error(ErrorCode.ID_TOKEN_INVALID, `${provider.id} did not return an id_token`);
  }
  if (!isNonEmptyString(ep.jwksUri)) {
    throw invalidArgument(`provider ${provider.id} is OIDC but has no jwks_uri`);
  }
  // The nonce is minted at flow start; a session without one was tampered
  // with or came from a client-held store, so replay protection is gone.
  if (!isNonEmptyString(session.nonce)) {
    throw new OAuth2Error(ErrorCode.NONCE_MISMATCH, 'flow session carries no nonce to bind the id_token to');
  }
  // One resolver per provider: its TTL cache and kid-miss refetch survive key rotation.
  provider._jwks ??= createRemoteJWKS(ep.jwksUri, provider.def.jwksOptions);
  const verified = await verifyIdToken(tokens.id_token, {
    jwks: provider._jwks,
    issuer: /** @type {string} */ (ep.issuer),
    clientId: provider.clientId,
    nonce: session.nonce,
    clockTolerance,
    algs: provider.def.idTokenAlgs ?? DEFAULT_ID_TOKEN_ALGS,
    requireAtHash: provider.def.requireAtHash,
    maxAge: provider.def.idTokenMaxAge,
    accessToken: isNonEmptyString(tokens.access_token) ? tokens.access_token : undefined,
    code: /** @type {string} */ (query.code),
  });
  return verified.claims;
}

/**
 * Start from the id_token claims (Apple has no userinfo) and layer the
 * userinfo endpoint on top when there is one. A secondary email endpoint
 * (GitHub, Bitbucket) is called at the same time; it is optional, so an
 * error answer there (a token without the email scope) leaves the login
 * without the list and adds an `EMAIL_UNAVAILABLE` warning. A transport
 * failure still fails the login.
 *
 * @param {ResolvedProvider} provider
 * @param {ResolvedEndpoints} ep
 * @param {Record<string, unknown>} tokens
 * @param {Record<string, unknown> | undefined} idClaims
 * @param {Warning[]} warnings
 * @returns {Promise<{ raw: Record<string, unknown>, userinfo: Record<string, unknown> | undefined }>}
 */
async function fetchProfile(provider, ep, tokens, idClaims, warnings) {
  /** @type {Record<string, unknown>} */
  let raw = idClaims ? { ...idClaims } : {};
  if (!isNonEmptyString(ep.userinfoEndpoint) || !isNonEmptyString(tokens.access_token)) {
    return { raw, userinfo: undefined };
  }
  const get = (/** @type {string} */ url) =>
    getJson(
      url,
      { token: /** @type {string} */ (tokens.access_token) },
      { headers: provider.def.userinfoHeaders ?? provider.def.tokenHeaders, errorCode: ErrorCode.USERINFO_FAILED },
    );

  const emailEndpoint = provider.def.emailEndpoint;
  const [userinfo, emails] = await Promise.all([
    get(ep.userinfoEndpoint),
    isNonEmptyString(emailEndpoint) ? optionalEmails(get(emailEndpoint), provider, warnings) : undefined,
  ]);
  // OIDC Core §5.3.2: the UserInfo `sub` MUST be present and MUST be the
  // id_token subject, or none of the response may be used.
  if (idClaims && (!isNonEmptyString(userinfo.sub) || userinfo.sub !== idClaims.sub)) {
    throw new OAuth2Error(ErrorCode.SUB_MISMATCH, 'userinfo sub does not match the id_token sub');
  }
  // Spread, not Object.assign: a `__proto__` member must stay plain data.
  raw = { ...raw, ...userinfo };
  if (emails !== undefined) {
    raw.emails = emails;
  }
  return { raw, userinfo };
}

/**
 * @param {Promise<Record<string, unknown>>} call  the secondary email request
 * @param {ResolvedProvider} provider
 * @param {Warning[]} warnings
 * @returns {Promise<Record<string, unknown> | undefined>}
 */
async function optionalEmails(call, provider, warnings) {
  try {
    return await call;
  } catch (err) {
    if (!(err instanceof OAuth2Error) || err.code !== ErrorCode.USERINFO_FAILED) {
      throw err;
    }
    warnings.push({
      code: WarningCode.EMAIL_UNAVAILABLE,
      message: `${provider.id} did not return the email list; the login has no verified email`,
    });
    return undefined;
  }
}

/**
 * @param {ResolvedProvider} provider
 * @param {Record<string, unknown>} raw
 * @param {Record<string, unknown> | undefined} idClaims
 * @param {CallbackOptions} opts
 * @param {Warning[]} warnings
 * @returns {NormalizedUser}
 */
function resolveUser(provider, raw, idClaims, { query, unverifiedEmail }, warnings) {
  const mapped = provider.def.mapUser(raw, idClaims);
  // The one subject check for every provider: an answer without a user id
  // (a provider error body, an empty profile) must never log anyone in.
  if (!isObject(mapped) || !isNonEmptyString(mapped.sub)) {
    throw new OAuth2Error(ErrorCode.INVALID_SUBJECT, `${provider.id} did not return a usable user id`);
  }

  /** @type {Record<string, unknown>} */
  const fields = { ...mapped };
  for (const [key, value] of Object.entries(provider.def.mapCallbackParams?.(query) ?? {})) {
    fields[key] ??= value;
  }
  // An email that is not positively verified must not be used to link
  // accounts (Entra's mutable `email`, Facebook, GitHub without
  // `user:email`: the nOAuth account-takeover class). A provider that
  // merely omits the flag counts as unverified too.
  if (isNonEmptyString(mapped.email) && mapped.emailVerified !== true) {
    const policy = unverifiedEmail ?? 'omit';
    if (policy === 'reject') {
      throw new OAuth2Error(ErrorCode.EMAIL_UNVERIFIED, `${provider.id} did not report the email as verified`);
    }
    warnings.push({
      code: WarningCode.EMAIL_UNVERIFIED,
      message:
        mapped.emailVerified === false
          ? `${provider.id} reports the email as unverified`
          : `${provider.id} does not report the email as verified`,
    });
    if (policy === 'omit') {
      fields.unverifiedEmail = mapped.email;
      delete fields.email;
    }
  }

  return /** @type {NormalizedUser} */ ({ ...fields, provider: provider.id, raw });
}
