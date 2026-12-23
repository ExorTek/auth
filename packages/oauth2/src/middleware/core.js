/**
 * Framework-agnostic core for the RP social-login middleware. Backends
 * serve every platform, so the flow supports two interaction modes over
 * the same `createOAuth` core (`authorize` → provider, `callback` →
 * user):
 *
 *   - **`web`** (server-rendered browser apps) — `GET` redirects; the flow
 *     session (`state` / PKCE `codeVerifier` / `nonce`) rides in an
 *     HMAC-signed httpOnly cookie, or in `createOAuth`'s server `store`.
 *     A `form_post` provider (Apple) answers with a POST instead of a GET.
 *   - **`api`** (mobile / SPA / CLI / desktop / TV) — JSON in, JSON out;
 *     the client holds the opaque flow session (like it already holds the
 *     PKCE verifier, RFC 8252 / AppAuth) and echoes it back on callback.
 *     No cookies, no redirects.
 *
 * The session travels three ways — cookie, server store, or client-held —
 * and `createOAuth` is agnostic to all three; this module only picks the
 * transport per mode. A `secret` makes the session tamper-evident (HMAC)
 * wherever the client can see it (cookie / client-held).
 */
import { createHash, randomBytes } from 'node:crypto';

import { encrypt as jweEncrypt, decrypt as jweDecrypt } from '@exortek/jwe';
import { parseCookies, serialiseCookie, serialiseDeleteCookie } from '@exortek/shared/cookie';
import { hmac } from '@exortek/shared/hmac';
import { encode as base64urlEncode } from '@exortek/shared/base64url';
import { timingSafeEqualString } from '@exortek/shared/timing-safe';
import { isFunction, isInteger, isNonEmptyString, isNumber, isObject, isString } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../internal/errors.js';
import { invalidArgument } from '../internal/guards.js';

// The flow session is sealed with `dir` + A256GCM under a key derived
// from the caller's secret — a full JWE (RFC 7516), symmetric.
const SEAL_ALG = 'dir';
const SEAL_ENC = 'A256GCM';

const DEFAULT_LOGIN_PATH = '/auth/:provider';
const DEFAULT_CALLBACK_PATH = '/auth/:provider/callback';
const DEFAULT_COOKIE_NAME = 'oauth_flow';
const HOST_PREFIX = '__Host-';
const BINDING_COOKIE_NAME = 'oauth_bind';
const BINDING_BYTES = 32;

/** @typedef {ReturnType<typeof normalizeLoginConfig>} ResolvedLoginConfig */
// For a hub that does not say how long it accepts a session: createOAuth's default.
const DEFAULT_MAX_AGE_SEC = 600; // 10 minutes

/**
 * @typedef {'web' | 'api'} LoginMode
 *
 * @typedef {import('../flow/callback.js').CallbackResult & { provider: string }} LoginResult
 *
 * @typedef {Object} LoginRequestContext  the native request / response: `req` / `res` (Express) or `request` / `reply` (Fastify)
 * @property {any} [req]
 * @property {any} [res]
 * @property {any} [request]
 * @property {any} [reply]
 *
 * @typedef {LoginResult & LoginRequestContext} LoginSuccessContext
 * @typedef {LoginRequestContext & { error: unknown }} LoginErrorContext
 *
 * @typedef {Object} LoginConfig
 * @property {ReturnType<import('../oauth.js').createOAuth>} oauth
 * @property {LoginMode} [mode='web']
 * @property {string} [loginPath='/auth/:provider']              start route (router `:provider` syntax)
 * @property {string} [callbackPath='/auth/:provider/callback']  MUST match the `callback` template given to createOAuth
 * @property {{ name?: string, secret?: string, path?: string, secure?: boolean, sameSite?: 'lax'|'strict'|'none', maxAge?: number }} [cookie]
 * @property {string} [secret]                         key to protect the client-held session (api mode)
 * @property {'sign' | 'jwe'} [seal='sign']            'sign' = HMAC (tamper-evident); 'jwe' = encrypt (also confidential)
 * @property {string[]} [scope]
 * @property {(ctx: LoginSuccessContext) => unknown} [onSuccess]
 * @property {(ctx: LoginErrorContext) => unknown} [onError]
 * @property {string} [attach='oauth']
 */

const MIN_SECRET_BYTES = 32;

/**
 * @param {LoginConfig} config
 */
export function normalizeLoginConfig(config) {
  if (!isObject(config) || !isObject(config.oauth) || !isFunction(config.oauth.authorize)) {
    throw invalidArgument('RP login middleware requires an { oauth } from createOAuth');
  }
  const mode = config.mode === 'api' ? 'api' : 'web';
  const cookie = isObject(config.cookie) ? config.cookie : {};
  // The protection key: `cookie.secret` in web mode, `secret` in api mode.
  const secret = mode === 'web' ? cookie.secret : (config.secret ?? cookie.secret);
  // `sign` (HMAC, tamper-evident) is the default; `jwe` additionally
  // encrypts so the client can't read state / verifier / nonce. Both need
  // a secret.
  const seal = config.seal === 'jwe' ? 'jwe' : 'sign';
  if (seal === 'jwe' && !isNonEmptyString(secret)) {
    throw invalidArgument("seal: 'jwe' requires a secret");
  }
  // api mode hands the flow session (PKCE verifier, nonce, state,
  // createdAt) to the client to bring back — unsigned, the client could
  // rewrite any of it, including the createdAt the freshness check trusts.
  if (mode === 'api' && !isNonEmptyString(secret)) {
    throw invalidArgument("mode: 'api' requires a secret to sign the flow session");
  }
  if (isNonEmptyString(secret) && Buffer.byteLength(secret, 'utf8') < MIN_SECRET_BYTES) {
    throw invalidArgument(`the flow-session secret must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  if (mode === 'web' && !isNonEmptyString(secret)) {
    // web mode carries the flow in a cookie (cookie.secret) or in the hub's
    // store; with neither, the login would fail only after the provider.
    if (isNonEmptyString(config.secret)) {
      throw invalidArgument("web mode takes its secret as cookie.secret; the top-level secret is for mode: 'api'");
    }
    if (config.oauth.hasStore === false) {
      throw invalidArgument('web mode needs cookie.secret, or a store on createOAuth to keep the flow session');
    }
  }

  const cookieMode = mode === 'web' && isNonEmptyString(secret);
  const cookiePath = isNonEmptyString(cookie.path) ? cookie.path : '/';
  const cookieSecure = cookie.secure ?? true;
  // The provider sends the browser back with a cross-site redirect (or POST),
  // which never carries a SameSite=Strict cookie: every login would fail.
  if (isString(cookie.sameSite) && cookie.sameSite.toLowerCase() === 'strict') {
    throw invalidArgument(
      "cookie.sameSite 'strict' cannot work: the provider's cross-site redirect back never carries the cookie",
    );
  }
  if (mode === 'web' && !cookieSecure && needsPostCallback(config)) {
    throw invalidArgument(FORM_POST_NEEDS_SECURE);
  }
  // `__Host-` stops a sibling subdomain planting a flow cookie (cookie
  // tossing); it needs Secure and Path=/, so a loopback-http setup falls
  // back to the plain name.
  const cookieName = isNonEmptyString(cookie.name)
    ? cookie.name
    : cookieSecure && cookiePath === '/'
      ? `${HOST_PREFIX}${DEFAULT_COOKIE_NAME}`
      : DEFAULT_COOKIE_NAME;
  const bindBrowser = mode === 'web' && !cookieMode;
  const bindingCookieName =
    cookieSecure && cookiePath === '/' ? `${HOST_PREFIX}${BINDING_COOKIE_NAME}` : BINDING_COOKIE_NAME;

  return Object.freeze({
    oauth: config.oauth,
    mode,
    // The routes are taken verbatim, not built from a base — the callback
    // path must equal the `callback` template redirect_uri is derived from.
    loginPath: isNonEmptyString(config.loginPath) ? config.loginPath : DEFAULT_LOGIN_PATH,
    callbackPath: isNonEmptyString(config.callbackPath) ? config.callbackPath : DEFAULT_CALLBACK_PATH,
    // web mode uses a cookie only when a secret is present; otherwise the
    // server `store` on createOAuth carries the session.
    cookieMode,
    // web mode without a secret keeps the flow in the server store, which
    // is looked up by `state` alone. The `state` is in the callback URL an
    // attacker can hand to a victim, so a random per-browser binding rides
    // in its own cookie and must come back with the callback.
    bindBrowser,
    // `__Host-` needs Secure and Path=/; fall back to a plain name otherwise.
    bindingCookieName,
    signed: isNonEmptyString(secret),
    seal,
    cookieName,
    // The cookie a failed callback must still expire — a flow session left
    // in the browser stays replayable until it ages out.
    failureClearCookie: cookieMode ? cookieName : bindBrowser ? bindingCookieName : null,
    secret,
    cookieOptions: {
      path: cookiePath,
      // `lax` lets the provider's top-level redirect carry the cookie back.
      sameSite: cookie.sameSite ?? 'lax',
      secure: cookieSecure,
      // The cookie must not expire before the session inside it does.
      maxAge: isInteger(cookie.maxAge) ? cookie.maxAge : sessionMaxAgeSec(config.oauth),
    },
    scope: config.scope,
    onSuccess: config.onSuccess,
    onError: config.onError,
    attach: isNonEmptyString(config.attach) ? config.attach : 'oauth',
  });
}

/** @param {{ maxAuthAgeMs?: number }} oauth @returns {number} */
function sessionMaxAgeSec(oauth) {
  return isNumber(oauth.maxAuthAgeMs) ? Math.ceil(oauth.maxAuthAgeMs / 1000) : DEFAULT_MAX_AGE_SEC;
}

/**
 * Begin a login. Returns the provider `authorizeUrl`, the (optionally
 * signed) `session`, and — web + cookie mode — the cookie to set.
 *
 * @param {ReturnType<typeof normalizeLoginConfig>} config
 * @param {string} provider
 * @param {{ scope?: string[] }} [options]
 * @returns {Promise<{
 *   authorizeUrl: string,
 *   session: string,
 *   warnings: unknown,
 *   setCookie: { name: string, value: string, options: import('@exortek/shared/cookie').CookieOptions } | null,
 * }>}
 */
export async function startLogin(config, provider, options = {}) {
  const binding = config.bindBrowser ? base64urlEncode(randomBytes(BINDING_BYTES)) : undefined;
  const { url, session, warnings } = await config.oauth.authorize(provider, {
    scope: options.scope ?? config.scope,
    sessionBinding: binding,
    // Only store mode needs the hub's store; a cookie or the client carries
    // the session otherwise, and a stored copy would only pile up.
    persist: config.bindBrowser,
  });
  const carried = await protectSession(config, session);
  const cookieOptions = flowCookieOptions(config, provider);

  let setCookie = null;
  if (config.cookieMode) {
    setCookie = { name: config.cookieName, value: carried, options: cookieOptions };
  } else if (binding) {
    setCookie = { name: config.bindingCookieName, value: binding, options: cookieOptions };
  }

  return { authorizeUrl: url, session: carried, warnings, setCookie };
}

/**
 * Complete a login. The session is recovered per mode: from the cookie
 * (web) or from the caller-supplied client-held value (api / store mode
 * passes neither and lets `createOAuth`'s store look it up by `state`).
 *
 * @param {ReturnType<typeof normalizeLoginConfig>} config
 * @param {string} provider
 * @param {Record<string, unknown>} query    the callback params (`code`, `state`, `iss`, …)
 * @param {{ cookieValue?: string, bindingValue?: string, session?: string, method?: string }} [carrier]
 *   `method` is the HTTP method a web-mode callback arrived on; it must be the provider's.
 * @returns {Promise<{ result: LoginResult, clearCookie: string | null }>}
 */
export async function completeLogin(config, provider, query, carrier = {}) {
  if (carrier.method !== undefined && (carrier.method === 'POST') !== usesFormPost(config, provider)) {
    throw invalidArgument(`${provider} does not deliver its callback by ${carrier.method}`);
  }
  const raw = config.cookieMode ? carrier.cookieValue : carrier.session;
  let session;
  if (isNonEmptyString(raw)) {
    session = await unprotectSession(config, raw);
    if (!isNonEmptyString(session)) {
      throw new OAuth2Error(ErrorCode.MISSING_STATE, 'missing or tampered flow session');
    }
  } else if (config.mode === 'api' || config.cookieMode) {
    // These modes MUST carry a session; store mode legitimately has none.
    throw new OAuth2Error(ErrorCode.MISSING_STATE, 'no flow session supplied on the callback');
  }

  /** @type {{ session?: string, sessionBinding?: string }} */
  const options = session ? { session } : {};
  if (config.bindBrowser && isNonEmptyString(carrier.bindingValue)) {
    options.sessionBinding = carrier.bindingValue;
  }
  const result = await config.oauth.callback(provider, query, options);

  let clearCookie = null;
  if (config.cookieMode) {
    clearCookie = config.cookieName;
  } else if (config.bindBrowser) {
    clearCookie = config.bindingCookieName;
  }
  return { result: { ...result, provider }, clearCookie };
}

// FORM_POST CALLBACK (Sign in with Apple)

const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';
const FORM_POST_NEEDS_SECURE =
  'a provider on the hub answers with a cross-site POST (form_post), which needs a SameSite=None; Secure cookie: ' +
  'leave cookie.secure on';
export const MAX_FORM_BODY_BYTES = 16 * 1024;

/**
 * Whether any provider on the hub answers by POST, i.e. whether the callback
 * path needs a POST route next to the GET one.
 *
 * @param {LoginConfig} config @returns {boolean}
 */
export function needsPostCallback(config) {
  const { oauth } = config;
  return config.mode !== 'api' && (oauth.providers ?? []).some(name => usesFormPost(config, name));
}

/**
 * The fields of a `form_post` callback. Uses the body an app-wide parser
 * already produced, otherwise reads the request stream, so no body parser is
 * needed. Any other content type is refused.
 *
 * @param {any} req  the Node request, or an object with its `headers` and a parsed `body`
 * @returns {Promise<Record<string, unknown>>}
 */
export async function readFormBody(req) {
  const type = String(req.headers['content-type'] ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (type !== FORM_CONTENT_TYPE) {
    throw invalidArgument(`a POST callback must be ${FORM_CONTENT_TYPE}`);
  }
  let { body } = req;
  // Some parsers leave `{}` behind for a type they skipped, with the stream unread.
  const parsed = isObject(body) && !Buffer.isBuffer(body) && Object.keys(body).length > 0;
  if (parsed) {
    return body;
  }
  if (!isString(body) && !Buffer.isBuffer(body)) {
    body = req.readableEnded === false ? await readCapped(req) : '';
  }
  return Object.fromEntries(new URLSearchParams(String(body)));
}

/**
 * Read a form body of at most {@link MAX_FORM_BODY_BYTES}. A larger declared
 * `content-length` is refused before anything is read; a body that passes
 * the cap while streaming is refused at that point and the rest is left
 * unread (the stream is paused, not drained), so an anonymous upload costs
 * no more than the cap. The adapter closes the connection after its answer.
 *
 * @param {any} stream  the Node request
 * @returns {Promise<string>}
 */
function readCapped(stream) {
  const declared = Number(stream.headers?.['content-length']);
  if (Number.isFinite(declared) && declared > MAX_FORM_BODY_BYTES) {
    return Promise.reject(invalidArgument('the callback body is too large'));
  }
  return new Promise((resolve, reject) => {
    /** @type {Buffer[]} */
    const chunks = [];
    let size = 0;
    const cleanup = () => {
      stream.off('data', onData);
      stream.off('end', onEnd);
      stream.off('error', onFail);
    };
    const onData = (/** @type {Buffer} */ chunk) => {
      size += chunk.length;
      if (size > MAX_FORM_BODY_BYTES) {
        cleanup();
        stream.pause();
        reject(invalidArgument('the callback body is too large'));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      cleanup();
      resolve(Buffer.concat(chunks).toString('utf8'));
    };
    const onFail = (/** @type {unknown} */ err) => {
      cleanup();
      reject(err);
    };
    stream.on('data', onData);
    stream.on('end', onEnd);
    stream.on('error', onFail);
  });
}

/** @type {WeakMap<object, Set<string>>} */
const postCallbackRoutes = new WeakMap();

/**
 * Record that a login mount registers `POST path` on `app`, and refuse a
 * second one: web mode adds a POST callback for a form_post provider, and API
 * mode takes its callback by POST, so the two cannot share a callback path.
 * Fastify would refuse the duplicate route with its own error; Express would
 * let the first route answer the other mode's callbacks.
 *
 * @param {object} app  the Express app / router or the Fastify instance
 * @param {string} path
 */
export function claimPostCallback(app, path) {
  let paths = postCallbackRoutes.get(app);
  if (!paths) {
    paths = new Set();
    postCallbackRoutes.set(app, paths);
  }
  if (paths.has(path)) {
    throw invalidArgument(
      `POST ${path} is already the callback route of another login mount: give web and api mode different ` +
        'loginPath / callbackPath values',
    );
  }
  paths.add(path);
}

/** @param {{ oauth: any }} config @param {string} provider @returns {boolean} */
function usesFormPost(config, provider) {
  return isFunction(config.oauth.callbackMethod) && config.oauth.callbackMethod(provider) === 'POST';
}

/**
 * Attributes of the flow / binding cookie for one provider.
 *
 * A `form_post` callback is a cross-site POST, on which browsers send only
 * `SameSite=None; Secure` cookies. Giving up `Lax` does not open the flow to
 * CSRF: a forged POST still needs the `state` held by this browser's cookie
 * (or its binding), and the code is exchanged with that flow's PKCE verifier
 * and checked against its nonce. The cookie stays HttpOnly, short-lived and,
 * with the `__Host-` name, unplantable by a sibling subdomain.
 *
 * @param {ReturnType<typeof normalizeLoginConfig>} config @param {string} provider
 */
function flowCookieOptions(config, provider) {
  const options = { ...config.cookieOptions, httpOnly: true };
  if (!usesFormPost(config, provider)) {
    return options;
  }
  if (!options.secure) {
    throw invalidArgument(FORM_POST_NEEDS_SECURE);
  }
  return { ...options, sameSite: /** @type {const} */ ('none') };
}

// SESSION SIGNING (tamper-evidence wherever the client can see the value)

/**
 * `value.sig` with `sig = base64url(HMAC-SHA256(secret, value))`.
 *
 * @param {string} value @param {string} secret @returns {string}
 */
export function signValue(value, secret) {
  return `${value}.${base64urlEncode(/** @type {Buffer} */ (hmac('sha256', secret, value)))}`;
}

/**
 * Constant-time verify; returns the payload or `undefined` on any
 * signature mismatch.
 *
 * @param {string | undefined} signed @param {string} secret @returns {string | undefined}
 */
export function unsignValue(signed, secret) {
  if (!isNonEmptyString(signed)) {
    return undefined;
  }
  const dot = signed.lastIndexOf('.');
  if (dot === -1) {
    return undefined;
  }
  const value = signed.slice(0, dot);
  const expected = base64urlEncode(/** @type {Buffer} */ (hmac('sha256', secret, value)));
  return timingSafeEqualString(signed.slice(dot + 1), expected) ? value : undefined;
}

/**
 * `seal: 'jwe'` — encrypt the session as a compact JWE (`dir` + A256GCM)
 * so the client sees only ciphertext, not the `state` / `codeVerifier` /
 * `nonce`. The key is derived from the caller's secret.
 *
 * @param {string} value @param {string} secret @returns {Promise<string>}
 */
export async function sealValue(value, secret) {
  return jweEncrypt(value, sealKey(secret), { alg: SEAL_ALG, enc: SEAL_ENC });
}

/**
 * Decrypt a sealed session; `undefined` on any failure (tampered / wrong
 * key / not a JWE).
 *
 * @param {string | undefined} sealed @param {string} secret @returns {Promise<string | undefined>}
 */
export async function unsealValue(sealed, secret) {
  if (!isNonEmptyString(sealed)) {
    return undefined;
  }
  try {
    const { payload } = await jweDecrypt(sealed, sealKey(secret), { alg: [SEAL_ALG], enc: [SEAL_ENC] });
    return Buffer.isBuffer(payload) ? payload.toString('utf8') : String(payload);
  } catch {
    return undefined;
  }
}

/** @param {string} secret @returns {Buffer} a 32-byte A256GCM key */
function sealKey(secret) {
  return createHash('sha256').update(secret).digest();
}

/**
 * Protect the flow session for transport per the configured strategy.
 *
 * @param {{ secret?: string, seal?: string, signed?: boolean }} config @param {string} value @returns {Promise<string>}
 */
async function protectSession(config, value) {
  if (config.seal === 'jwe') {
    return sealValue(value, /** @type {string} */ (config.secret));
  }
  return config.signed ? signValue(value, /** @type {string} */ (config.secret)) : value;
}

/**
 * Protect a flow session for a cookie the client holds — HMAC-signed by
 * default, encrypted with `seal: 'jwe'`. For RP adapters outside this
 * package (`@exortek/oidc`) that carry the flow in their own cookie.
 *
 * @param {string} value
 * @param {{ secret: string, seal?: 'sign' | 'jwe' }} options
 * @returns {Promise<string>}
 */
export function sealFlowSession(value, options) {
  return protectSession(flowProtection(options), value);
}

/**
 * Inverse of {@link sealFlowSession}; `undefined` when the value was
 * tampered with, forged, or sealed under another secret.
 *
 * @param {string | undefined} raw
 * @param {{ secret: string, seal?: 'sign' | 'jwe' }} options
 * @returns {Promise<string | undefined>}
 */
export function openFlowSession(raw, options) {
  return unprotectSession(flowProtection(options), raw);
}

/** @param {{ secret: string, seal?: string }} options */
function flowProtection(options) {
  if (!isObject(options) || !isNonEmptyString(options.secret)) {
    throw invalidArgument('a flow-session secret is required');
  }
  if (Buffer.byteLength(options.secret, 'utf8') < MIN_SECRET_BYTES) {
    throw invalidArgument(`the flow-session secret must be at least ${MIN_SECRET_BYTES} bytes`);
  }
  return { secret: options.secret, seal: options.seal === 'jwe' ? 'jwe' : 'sign', signed: true };
}

/**
 * Recover a protected flow session; `undefined` when it fails to verify.
 *
 * @param {{ secret?: string, seal?: string, signed?: boolean }} config @param {string | undefined} raw @returns {Promise<string | undefined>}
 */
async function unprotectSession(config, raw) {
  if (config.seal === 'jwe') {
    return unsealValue(raw, /** @type {string} */ (config.secret));
  }
  return config.signed ? unsignValue(raw, /** @type {string} */ (config.secret)) : raw;
}

/**
 * @typedef {Object} LoginOutcome  what an adapter has to send
 * @property {'redirect' | 'json' | 'result' | 'error'} type
 * @property {string[]} setCookies               serialised `Set-Cookie` values to append
 * @property {Record<string, string>} headers    response headers to set before anything is sent
 * @property {string} [location]                 `redirect`
 * @property {object} [json]                     `json`: the body; `result`: the default body, without tokens
 * @property {LoginResult} [result]              `result`: everything `onSuccess` receives
 * @property {any} [error]                       `error`
 */

/**
 * Every login response: the start carries the flow session (with the PKCE
 * verifier) and the callback the user, so no cache may keep them, and the
 * callback URL holds the code and state, so no page loaded from the
 * response may send it on as a referrer.
 */
const LOGIN_HEADERS = Object.freeze({ 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });

/**
 * The login flow of one config, free of any framework: adapters read the
 * native request, call `start` / `callback` and send the outcome.
 *
 * @param {LoginConfig} config
 */
export function createLoginFlow(config) {
  const cfg = normalizeLoginConfig(config);
  const api = cfg.mode === 'api';
  // Cleared with the attributes it was set with: a browser that refuses a
  // Secure cookie over http://localhost would otherwise never clear it.
  const expire = (/** @type {string} */ name, /** @type {string} */ provider) => {
    const { maxAge: _maxAge, ...attributes } = flowCookieOptions(cfg, provider);
    return serialiseDeleteCookie(name, attributes);
  };

  /**
   * @param {{ provider: string }} request
   * @returns {Promise<LoginOutcome>}
   */
  async function start({ provider }) {
    try {
      const { authorizeUrl, session, warnings, setCookie } = await startLogin(cfg, provider);
      if (api) {
        return { type: 'json', json: { authorizeUrl, session, warnings }, setCookies: [], headers: LOGIN_HEADERS };
      }
      const setCookies = setCookie ? [serialiseCookie(setCookie.name, setCookie.value, setCookie.options)] : [];
      return { type: 'redirect', location: authorizeUrl, setCookies, headers: LOGIN_HEADERS };
    } catch (error) {
      return { type: 'error', error, setCookies: [], headers: LOGIN_HEADERS };
    }
  }

  /**
   * @param {object} request
   * @param {string} request.provider
   * @param {string} [request.method]              web mode: the HTTP method of the callback
   * @param {Record<string, unknown>} [request.query]
   * @param {unknown} [request.body]               api mode: `{ session, code, state, … }`, parsed from JSON
   * @param {string} [request.contentType]        api mode: the request's `content-type`
   * @param {string} [request.cookieHeader]
   * @param {any} [request.form]                   web mode POST: what {@link readFormBody} reads
   * @returns {Promise<LoginOutcome>}
   */
  async function callback({ provider, method, query, body, cookieHeader, form, contentType }) {
    /** @type {unknown} */
    let state;
    try {
      let done;
      if (api) {
        assertJsonBody(contentType, body);
        const { session, ...fields } = /** @type {Record<string, any>} */ (isObject(body) ? body : {});
        done = await completeLogin(cfg, provider, fields, { session });
      } else {
        const cookies = parseCookies(cookieHeader);
        const fields = method === 'POST' ? await readFormBody(form) : query;
        state = /** @type {Record<string, unknown>} */ (fields)?.state;
        done = await completeLogin(cfg, provider, /** @type {Record<string, unknown>} */ (fields), {
          cookieValue: cookies[cfg.cookieName],
          bindingValue: cookies[cfg.bindingCookieName],
          method,
        });
      }
      const result = done.result;
      // The default body never carries the provider tokens, nor `user.raw`
      // (every id_token claim, the whole UserInfo answer, the email list).
      const { raw: _raw, ...user } = /** @type {Record<string, unknown>} */ (result.user);
      const json = { user, warnings: result.warnings, provider: result.provider };
      return {
        type: 'result',
        result,
        json,
        setCookies: done.clearCookie ? [expire(done.clearCookie, provider)] : [],
        headers: LOGIN_HEADERS,
      };
    } catch (error) {
      const keep = notThisFlow(error) || !isNonEmptyString(state);
      const setCookies = cfg.failureClearCookie && !keep ? [expire(cfg.failureClearCookie, provider)] : [];
      return { type: 'error', error, setCookies, headers: LOGIN_HEADERS };
    }
  }

  return { config: cfg, start, callback };
}

/**
 * API mode has no browser binding: the client brings the flow session back.
 * Only JSON is taken, because a cross-site HTML form can post a
 * form-encoded body (an attacker's session, code and state) to an app with a
 * form parser, which is login CSRF as soon as `onSuccess` sets a cookie.
 *
 * @param {string | undefined} contentType
 * @param {unknown} body
 */
function assertJsonBody(contentType, body) {
  const type = String(contentType ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (type !== 'application/json') {
    throw invalidArgument('an api-mode callback must be sent as application/json');
  }
  if (body === undefined) {
    throw invalidArgument('api mode needs a parsed JSON body: mount a JSON body parser such as express.json()');
  }
}

// A callback refused for one of these, or one that carries no `state`, was
// never tied to the flow cookie this browser holds: it is a link from
// someone else's flow or from none. Expiring the cookie would cancel the
// login this browser has in progress.
/** @type {Set<string>} */
const NOT_THIS_FLOW = new Set([ErrorCode.STATE_MISMATCH, ErrorCode.SESSION_MISMATCH, ErrorCode.CONTEXT_MISMATCH]);

/** @param {unknown} error @returns {boolean} */
function notThisFlow(error) {
  return error instanceof OAuth2Error && NOT_THIS_FLOW.has(error.code);
}

/**
 * The JSON answer to a failed flow, when the adapter writes one itself. Only a client-side {@link OAuth2Error}
 * is described; any other message may carry internals (a driver error thrown
 * by `onSuccess`, an upstream failure), so it never reaches the response.
 *
 * @param {unknown} error
 * @returns {{ status: number, body: { error: string, error_description: string } }}
 */
export function errorAnswer(error) {
  const known = error instanceof OAuth2Error;
  const status = known && isInteger(error.status) ? error.status : 500;
  if (known && status < 500) {
    return { status, body: { error: error.code, error_description: error.message } };
  }
  return { status, body: { error: 'server_error', error_description: 'the server could not complete the request' } };
}
