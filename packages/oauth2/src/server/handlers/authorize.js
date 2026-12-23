/**
 * Authorization endpoint (RFC 6749 §4.1.1, OAuth 2.1). Code grant only —
 * the implicit and hybrid response types are gone. PKCE S256 is required
 * (OAuth 2.1); `state` is echoed and `iss` is always returned (RFC
 * 9207). Errors only redirect back to the client once the `client_id` and
 * an exact-matching `redirect_uri` are trusted — an unknown client or a
 * bad redirect URI is shown directly, never bounced (open-redirect lever).
 *
 * The resource owner's identity comes from the caller's `authenticateUser`
 * hook: the host application owns login + consent UI and routes to this
 * handler only once the user has authenticated and approved the request.
 * A `null` result is treated as the user declining (`access_denied`). The
 * consent screen is the host's too: the hook is told what is being asked for,
 * and its result must carry `consent: true` unless the client may skip consent.
 */
import { isArray, isInteger, isNonEmptyString, isNumber, isObject, isString } from '@exortek/shared/predicates';

import { randomToken } from '../../internal/state.js';
import { ProtocolError, ServerError } from '../errors.js';
import { normalizeRequest } from '../request.js';
import { redirect, redirectError, errorRedirectParams, jsonError } from '../response.js';
import { resolvePkceChallenge } from '../security/pkce.js';
import { packResources, requestedResources } from '../security/resource.js';
import { validateAuthorizationDetails } from '../security/rar.js';
import { parseRequestObject, signJarmResponse } from '../security/jar-jarm.js';
import { requiresSignedRequestObject, SIGNED_REQUEST_PARAM } from '../security/signed-request.js';
import { assertWithinCeiling, parseScope, scopeCeiling } from '../security/scope.js';

/**
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createAuthorizeHandler(config) {
  return async function authorizeHandler(raw) {
    // Untrusted until the client + redirect URI are validated.
    let redirectUri;
    // Set once a JARM (response_mode=jwt) request is accepted: errors are
    // then signed for this client too.
    let jarmAudience;
    try {
      const req = normalizeRequest(raw);
      // HEAD (which frameworks add to GET routes) must not run the hook and
      // mint a code; RFC 6749 §3.1 defines GET and POST only.
      if (req.method !== 'GET' && req.method !== 'POST') {
        throw new ServerError(ProtocolError.INVALID_REQUEST, 'the authorization endpoint accepts GET and POST only', {
          status: 405,
          headers: { allow: 'GET, POST' },
        });
      }
      const { params, fromPar, signed, spend } = await resolveRequestParams(req, config);
      const client = await requireClient(params.client_id, config);

      redirectUri = requireRegisteredRedirectUri(params.redirect_uri, client);
      // From here every failure is redirectable back to the client.
      const state = isNonEmptyString(params.state) ? params.state : undefined;

      if (params.response_type !== 'code') {
        throw new ServerError(ProtocolError.UNSUPPORTED_RESPONSE_TYPE, 'only response_type=code is supported', {
          redirectable: true,
          state,
        });
      }
      if (!client.responseTypes.includes('code')) {
        throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client is not permitted the code response type', {
          redirectable: true,
          state,
        });
      }
      // response_mode: `query` is the default; `jwt` (JARM) only when the
      // server is configured for it. An unrecognised mode is rejected
      // rather than silently downgraded to query.
      if (isNonEmptyString(params.response_mode)) {
        const allowed = config.jarm ? ['query', 'jwt'] : ['query'];
        if (!allowed.includes(params.response_mode)) {
          throw new ServerError(
            ProtocolError.INVALID_REQUEST,
            `unsupported response_mode ${JSON.stringify(params.response_mode)}`,
            {
              redirectable: true,
              state,
            },
          );
        }
      }
      if (params.response_mode === 'jwt') {
        jarmAudience = client.clientId;
      }
      // PAR is required by the server OR by this client's registration.
      if ((config.requirePar || client.requirePushedAuthorizationRequests === true) && !fromPar) {
        throw new ServerError(ProtocolError.INVALID_REQUEST, 'this client requires a pushed authorization request', {
          redirectable: true,
          state,
        });
      }

      if (requiresSignedRequestObject(config, client) && !signed) {
        throw new ServerError(ProtocolError.INVALID_REQUEST, 'this client requires a signed request object', {
          redirectable: true,
          state,
        });
      }

      const challenge = resolvePkceChallenge(params, { redirectableState: state });
      const scope = resolveScope(params.scope, client, config, state);

      // RFC 8707 resource indicator + RFC 9396 authorization_details are
      // validated up front so a malformed request fails before a code is
      // ever issued.
      const resources = requestedResourcesRedirectable(params.resource, state, config, client);
      const authorizationDetails = validateAuthorizationDetails(params.authorization_details, {
        allowedTypes: config.authorizationDetailsTypes,
        redirectableState: state,
      });

      const oidc = scope.includes('openid') ? parseOidcParams(params, state) : undefined;
      // `prompt=consent` asks for consent even from a client that may skip it.
      const skipConsent = client.skipConsent === true && !splitList(params.prompt).includes('consent');
      const authn = await config.authenticateUser(req, {
        clientId: client.clientId,
        redirectUri,
        scope,
        // Copies: what the hook does with them must not change the grant.
        resource: [...resources],
        authorizationDetails: /** @type {Array<Record<string, unknown>> | undefined} */ (
          structuredClone(authorizationDetails)
        ),
        skipConsent,
        prompt: oidc?.prompt ?? [],
        maxAge: oidc?.maxAge,
        acrValues: oidc?.acrValues ?? [],
        loginHint: oidc?.loginHint,
        idTokenHint: oidc?.idTokenHint,
        uiLocales: oidc?.uiLocales ?? [],
        claimsLocales: oidc?.claimsLocales ?? [],
        display: oidc?.display,
        claims: oidc?.claims,
      });
      // "Needs interaction": the host sends the user to log in / consent and
      // sends them back to this same URL. The pushed request or request object
      // is kept for that return trip; only a final decision spends it.
      if (isInteraction(authn)) {
        // OIDC Core §3.1.2.1: with prompt=none the OP must not show any UI.
        if (oidc?.prompt.includes('none')) {
          await spend();
          throw new ServerError(ProtocolError.INTERACTION_REQUIRED, 'prompt=none but the user must interact', {
            redirectable: true,
            state,
          });
        }
        return authn.response;
      }
      await spend();
      if (!authn || !isNonEmptyString(authn.subject)) {
        // OIDC Core §3.1.2.6: prompt=none must never show UI, so a missing
        // session is reported as login_required rather than a refusal.
        if (oidc?.prompt.includes('none')) {
          throw new ServerError(ProtocolError.LOGIN_REQUIRED, 'prompt=none but no user is signed in', {
            redirectable: true,
            state,
          });
        }
        throw new ServerError(ProtocolError.ACCESS_DENIED, 'the resource owner did not authorize the request', {
          redirectable: true,
          state,
        });
      }
      assertAuthTime(authn.authTime);
      enforceMaxAge(oidc?.maxAge, authn.authTime, state);
      // Signing in is not consenting: without an explicit `true`, no code.
      if (!skipConsent && authn.consent !== true) {
        // OIDC Core §3.1.2.6: prompt=none cannot show the consent screen.
        const code = oidc?.prompt.includes('none') ? ProtocolError.CONSENT_REQUIRED : ProtocolError.ACCESS_DENIED;
        throw new ServerError(code, 'the resource owner has not consented to this client', {
          redirectable: true,
          state,
        });
      }

      // The user may grant less than was asked for (a scope unticked on the
      // consent screen); never more.
      const granted = grantedByUser(authn, scope, authorizationDetails, config);

      const code = randomToken();
      await config.stores.authCode.save(
        code,
        {
          clientId: client.clientId,
          redirectUri,
          codeChallenge: challenge.codeChallenge,
          scope: granted.scope,
          nonce: isNonEmptyString(params.nonce) ? params.nonce : undefined,
          subject: authn.subject,
          authTime: authn.authTime,
          acr: isNonEmptyString(authn.acr) ? authn.acr : undefined,
          amr: isArray(authn.amr) ? authn.amr : undefined,
          sid: isNonEmptyString(authn.sid) ? authn.sid : undefined,
          resource: packResources(resources),
          authorizationDetails: granted.authorizationDetails,
          dpopJkt: isNonEmptyString(params.dpop_jkt) ? params.dpop_jkt : undefined,
          // Minted now so a replay of the code can revoke what it produced.
          familyId: randomToken(),
        },
        config.authorizationCodeTtlMs,
      );

      // JARM (response_mode=jwt): return the response params as a signed
      // JWT instead of bare query params (RFC 9101 / OIDC JARM).
      if (params.response_mode === 'jwt') {
        const response = await signJarmResponse({ code, state, iss: config.issuer }, client.clientId, config);
        return redirect(redirectUri, { response });
      }
      return redirect(redirectUri, { code, state, iss: config.issuer });
    } catch (err) {
      if (err instanceof ServerError && err.redirectable) {
        const signed =
          jarmAudience === undefined
            ? undefined
            : await signJarmResponse(errorRedirectParams(err, config.issuer), jarmAudience, config);
        return redirectError(redirectUri, err, { issuer: config.issuer, signed });
      }
      if (err instanceof ServerError) {
        return jsonError(err);
      }
      throw err;
    }
  };
}

// OIDC REQUEST PARAMETERS

// Largest max_age either encoding accepts (10 decimal digits).
const MAX_AGE_LIMIT = 9_999_999_999;

/**
 * Parse the OIDC Core §3.1.2.1 parameters the authorization server acts on.
 * Only called for `openid` requests; plain OAuth requests ignore them.
 *
 * @param {Record<string, any>} params
 * @param {string | undefined} state
 */
function parseOidcParams(params, state) {
  const fail = (/** @type {string} */ message) =>
    new ServerError(ProtocolError.INVALID_REQUEST, message, { redirectable: true, state });
  const prompt = isNonEmptyString(params.prompt) ? params.prompt.split(' ').filter(Boolean) : [];
  if (prompt.includes('none') && prompt.length > 1) {
    throw fail('prompt=none must not be combined with another prompt value');
  }
  let maxAge;
  if (params.max_age !== undefined) {
    // A string when form-encoded, a JSON number in a request object (OIDC Core §6.1).
    // Both forms share one ceiling: at most 10 digits.
    const raw = params.max_age;
    maxAge = isString(raw) && /^\d{1,10}$/.test(raw) ? Number(raw) : raw;
    if (!isInteger(maxAge) || maxAge < 0 || maxAge > MAX_AGE_LIMIT) {
      throw fail('max_age must be a non-negative integer number of seconds');
    }
  }
  let display;
  if (params.display !== undefined) {
    if (!OIDC_DISPLAY.includes(params.display)) {
      throw fail('display must be one of page, popup, touch or wap');
    }
    display = params.display;
  }
  let claims;
  if (params.claims !== undefined) {
    claims = parseClaimsParam(params.claims, fail);
  }
  return {
    prompt,
    maxAge,
    acrValues: splitList(params.acr_values),
    loginHint: isNonEmptyString(params.login_hint) ? params.login_hint : undefined,
    idTokenHint: isNonEmptyString(params.id_token_hint) ? params.id_token_hint : undefined,
    uiLocales: splitList(params.ui_locales),
    claimsLocales: splitList(params.claims_locales),
    display,
    claims,
  };
}

const OIDC_DISPLAY = ['page', 'popup', 'touch', 'wap'];

/**
 * @param {unknown} value
 * @returns {string[]}
 */
function splitList(value) {
  return isNonEmptyString(value) ? value.split(' ').filter(Boolean) : [];
}

/**
 * OIDC Core §5.5: `claims` is a JSON object. It is handed to the host as
 * parsed; the server does not act on it.
 *
 * @param {unknown} raw
 * @param {(message: string) => Error} fail
 * @returns {Record<string, unknown>}
 */
function parseClaimsParam(raw, fail) {
  let parsed;
  try {
    parsed = typeof raw === 'string' ? JSON.parse(raw) : raw;
  } catch {
    throw fail('claims must be valid JSON');
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw fail('claims must be a JSON object');
  }
  return /** @type {Record<string, unknown>} */ (parsed);
}

/**
 * What the user granted: the hook may return `scope` (a subset of the
 * requested scope) and `authorizationDetails` (entries whose `type` was
 * requested) to grant less than was asked for. A result that widens the
 * grant, or is not of that shape, is a host bug: a non-redirectable
 * `server_error`, so `onError` sees it and no code is issued.
 *
 * @param {Record<string, any>} authn
 * @param {string[]} scope
 * @param {unknown[] | undefined} authorizationDetails
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {{ scope: string[], authorizationDetails: unknown[] | undefined }}
 */
function grantedByUser(authn, scope, authorizationDetails, config) {
  const hostError = (/** @type {string} */ message) =>
    new ServerError(ProtocolError.SERVER_ERROR, `authenticateUser: ${message}`, { status: 500 });
  let grantedScope = scope;
  if (authn.scope !== undefined) {
    if (!isArray(authn.scope) || !authn.scope.every(s => isString(s) && scope.includes(s))) {
      throw hostError('scope must be an array holding only requested scopes');
    }
    grantedScope = [...new Set(/** @type {string[]} */ (authn.scope))];
  }
  let grantedDetails = authorizationDetails;
  if (authn.authorizationDetails !== undefined) {
    const typeOf = (/** @type {any} */ entry) => entry.type;
    const requestedTypes = new Set((authorizationDetails ?? []).map(typeOf));
    let details;
    try {
      details = validateAuthorizationDetails(authn.authorizationDetails, {
        allowedTypes: config.authorizationDetailsTypes,
      });
    } catch (cause) {
      throw hostError(`authorizationDetails are invalid: ${cause instanceof Error ? cause.message : String(cause)}`);
    }
    if (!details || !details.every(entry => requestedTypes.has(typeOf(entry)))) {
      throw hostError('authorizationDetails may only hold types that were requested');
    }
    grantedDetails = structuredClone(details);
  }
  return { scope: grantedScope, authorizationDetails: grantedDetails };
}

// Clock skew allowed between the host's clock and this server's.
const AUTH_TIME_SKEW_SEC = 60;

/**
 * `authTime` is stored and signed into the id_token as `auth_time`, so a
 * value that is not whole unix seconds or lies in the future (milliseconds,
 * typically) is a host bug: it would satisfy every `max_age`. Reported as a
 * non-redirectable `server_error`, so `onError` sees it and no code is issued.
 *
 * @param {unknown} authTime
 */
function assertAuthTime(authTime) {
  if (authTime === undefined) {
    return;
  }
  if (!isInteger(authTime) || authTime > Date.now() / 1000 + AUTH_TIME_SKEW_SEC) {
    throw new ServerError(
      ProtocolError.SERVER_ERROR,
      'authenticateUser returned an authTime that is not unix seconds in the past',
      { status: 500 },
    );
  }
}

/**
 * OIDC Core §3.1.2.1: `max_age` makes `auth_time` required and the
 * authentication must be no older than the limit. The hook is the one that
 * knows when the user last authenticated; a missing or stale `authTime`
 * cannot be accepted.
 *
 * @param {number | undefined} maxAge
 * @param {unknown} authTime
 * @param {string | undefined} state
 */
function enforceMaxAge(maxAge, authTime, state) {
  if (maxAge === undefined) {
    return;
  }
  const fresh = isNumber(authTime) && Date.now() / 1000 - authTime <= maxAge;
  if (!fresh) {
    throw new ServerError(ProtocolError.LOGIN_REQUIRED, 'the authentication is older than max_age', {
      redirectable: true,
      state,
    });
  }
}

// PARAMS

/**
 * The authorization request parameters. When PAR is used the params were
 * pushed via the back channel and are looked up by `request_uri`
 * (RFC 9126); the JAR signed-request-object path (RFC 9101) is layered in
 * `security/jar-jarm.js`. Plain front-channel query params are the base.
 *
 * Whether the params came from PAR is returned out of band (`fromPar`),
 * never as a parameter: anything inside `params` is attacker-reachable
 * (query string, form body, request object), so a flag carried there could
 * be forged to skip a PAR requirement. `signed` says the params came from a
 * verified request object, sent here or pushed; for a pushed request it is the
 * marker the PAR handler sets and no caller can.
 *
 * @param {import('../request.js').ServerRequest} req
 * @param {import('../config.js').ResolvedServerConfig} config
 * @returns {Promise<{ params: Record<string, any>, fromPar: boolean, signed: boolean, spend: () => Promise<void> }>}
 */
async function resolveRequestParams(req, config) {
  // RFC 6749 §3.1 allows the authorization request over POST too; Apple's
  // `response_mode=form_post` relies on it. The parameters then arrive in
  // the form body rather than the query string.
  const src = req.method === 'POST' ? req.form : req.query;

  const requestUri = src.request_uri;
  if (isNonEmptyString(requestUri)) {
    // RFC 9126 §4: client_id is still sent on the front channel and must
    // name the client that pushed the request.
    if (!isNonEmptyString(src.client_id)) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'client_id is required alongside request_uri');
    }
    // The request_uri travels in the browser URL and the user may be sent to
    // a login page and come back to it, so with a store that can `peek` it is
    // only read here and spent once the request reaches a final decision
    // (`spend`). A mismatched client_id can then neither burn it nor use it.
    // A store without `peek` has to consume it up front.
    const mismatch = () =>
      new ServerError(ProtocolError.INVALID_REQUEST, 'request_uri was pushed by a different client');
    const unknown = () =>
      new ServerError(ProtocolError.INVALID_REQUEST, 'request_uri is unknown, expired, or already used');
    if (typeof config.stores.par.peek === 'function') {
      const peeked = await config.stores.par.peek(requestUri);
      if (!peeked) {
        throw unknown();
      }
      if (peeked.client_id !== src.client_id) {
        throw mismatch();
      }
      return {
        params: { ...peeked },
        fromPar: true,
        signed: peeked[SIGNED_REQUEST_PARAM] === true,
        // Of two concurrent visits exactly one consumes it.
        spend: async () => {
          if (!(await config.stores.par.consume(requestUri))) {
            throw unknown();
          }
        },
      };
    }
    const pushed = await config.stores.par.consume(requestUri);
    if (!pushed) {
      throw unknown();
    }
    if (pushed.client_id !== src.client_id) {
      throw mismatch();
    }
    const signed = pushed[SIGNED_REQUEST_PARAM] === true;
    return { params: { ...pushed }, fromPar: true, signed, spend: async () => {} };
  }
  // JAR (RFC 9101): a signed request object supersedes the query params.
  if (isNonEmptyString(src.request)) {
    const { params, claimJti } = await parseRequestObject(src.request, src.client_id, config);
    return { params, fromPar: false, signed: true, spend: claimJti };
  }
  return { params: { ...src }, fromPar: false, signed: false, spend: async () => {} };
}

/**
 * Whether the authenticateUser hook asked for user interaction instead of
 * deciding: it returned `{ response }` — a ready response (typically a
 * redirect to a login or consent page).
 *
 * @param {unknown} authn
 * @returns {authn is { response: import('../response.js').ServerResponse }}
 */
function isInteraction(authn) {
  return isObject(authn) && isObject(authn.response) && isInteger(authn.response.status);
}

const UNTRUSTED_CLIENT_MESSAGE = 'client_id or redirect_uri is not valid';

/**
 * @param {string | undefined} clientId
 * @param {import('../config.js').ResolvedServerConfig} config
 */
async function requireClient(clientId, config) {
  if (!isNonEmptyString(clientId)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing client_id');
  }
  const client = await config.registry.getClient(clientId);
  if (!client) {
    // Same answer as a bad redirect_uri, and no `invalid_client` (which
    // carries a Basic challenge): the front channel must not reveal which
    // client ids exist.
    throw new ServerError(ProtocolError.INVALID_REQUEST, UNTRUSTED_CLIENT_MESSAGE);
  }
  return client;
}

/**
 * Match the presented `redirect_uri` against the client's registered
 * allowlist (RFC 6749 §3.1.2.3 / OAuth 2.1 — no prefix, no wildcard). A
 * mismatch must NOT redirect. The one exception is a loopback IP literal
 * (`http://127.0.0.1`, `http://[::1]`), where a native app binds an
 * ephemeral port and RFC 8252 §7.3 requires any port to match; `localhost`
 * is not covered. The presented URI is what gets bound to the code.
 *
 * @param {string | undefined} redirectUri
 * @param {import('../clients.js').Client} client
 * @returns {string}
 */
export function requireRegisteredRedirectUri(redirectUri, client) {
  if (!isNonEmptyString(redirectUri)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing redirect_uri');
  }
  if (!client.redirectUris.some(registered => redirectUriMatches(registered, redirectUri))) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, UNTRUSTED_CLIENT_MESSAGE);
  }
  return redirectUri;
}

const LOOPBACK_IP_LITERALS = new Set(['127.0.0.1', '[::1]']);

/**
 * @param {string} registered
 * @param {string} presented
 * @returns {boolean}
 */
function redirectUriMatches(registered, presented) {
  if (registered === presented) {
    return true;
  }
  const reg = parseLoopback(registered);
  const got = parseLoopback(presented);
  if (!reg || !got) {
    return false;
  }
  return reg.hostname === got.hostname && reg.pathname === got.pathname && reg.search === got.search;
}

/**
 * @param {string} value
 * @returns {URL | undefined} the URL when it is an http loopback IP literal
 */
function parseLoopback(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== 'http:' || !LOOPBACK_IP_LITERALS.has(url.hostname) || url.username || url.password || url.hash) {
    return undefined;
  }
  return url;
}

/**
 * Requested scope must be a subset of both the server's advertised scopes
 * and the client's registered `scope` (RFC 6749 §4.1.2.1). An
 * out-of-bounds scope is `invalid_scope`.
 *
 * @param {string | undefined} raw
 * @param {import('../clients.js').Client} client
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {string | undefined} state
 * @returns {string[]}
 */
function resolveScope(raw, client, config, state) {
  const requested = parseScope(raw);
  assertWithinCeiling(requested, scopeCeiling(client, config), { redirectable: true, state });
  return requested;
}

/**
 * Read and allowlist `resource` at the authorize step, re-raising the resource
 * layer's `invalid_target` as a redirectable error (we have a trusted
 * redirect_uri here).
 *
 * @param {unknown} raw
 * @param {string | undefined} state
 * @param {import('../config.js').ResolvedServerConfig} config
 * @param {import('../clients.js').Client} client
 * @returns {string[]}
 */
function requestedResourcesRedirectable(raw, state, config, client) {
  try {
    return requestedResources(raw, config, client);
  } catch (err) {
    if (err instanceof ServerError) {
      throw new ServerError(err.code, err.message, { redirectable: true, state });
    }
    throw err;
  }
}
