/**
 * `createOAuth` — the central multi-provider hub and the blessed
 * "connect to an auth server" path (no generic low-level client).
 * Providers are imported from their subpaths and passed in
 * as descriptors; the adapter owns the cross-cutting config (`baseUrl`,
 * `store`, `security` defaults) and drives every provider uniformly by
 * name. There is one API — a single provider is just a one-element
 * `createOAuth`.
 */
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isFunction, isNonEmptyString, isNumber, isObject } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from './internal/errors.js';
import { isStoreShaped } from './internal/store-shape.js';
import { resolveRedirectUri } from './internal/redirect-uri.js';
import { serializeSession, deserializeSession } from './internal/session.js';
import { resolveEndpoints } from './flow/endpoints.js';
import { buildAuthorization } from './flow/authorize.js';
import { assertSessionBinding, handleCallback } from './flow/callback.js';
import { assertNoErrorMember, assertTokenResponse, tokenEndpointRequest } from './flow/client-auth.js';
import { invalidArgument, parseClockToleranceSeconds } from './internal/guards.js';
import { DEFAULT_ID_TOKEN_ALGS, verifyIdToken } from './internal/id-token.js';

const DEFAULT_MAX_AUTH_AGE = '10m';

/**
 * @typedef {Object} OAuthConfig
 * @property {string} [baseUrl]                     app origin, e.g. `https://app.com`; required unless every provider sets `redirectUri`
 * @property {string} [callback]                    callback template, e.g. `/auth/{provider}/callback`; required unless every provider sets `redirectUri`
 * @property {SessionStore} [store]                 optional server-side session store (keyed by `state`); it must
 *   drop each entry after `ttlMs` itself — anonymous requests to the login route write to it
 * @property {{ maxAuthAge?: string|number, clockTolerance?: string|number, allowUnboundStore?: boolean, unverifiedEmail?: 'omit'|'warn'|'reject' }} [security]
 *   `unverifiedEmail` decides what a callback does with an email the provider
 *   does not positively report as verified (the nOAuth account-linking class):
 *   `'omit'` (default) drops it from `user.email` and moves it to
 *   `user.unverifiedEmail`; `'warn'` keeps it with an `EMAIL_UNVERIFIED`
 *   warning; `'reject'` fails the login with `EMAIL_UNVERIFIED`.
 *   `allowUnboundStore` lets `callback` complete a flow that was loaded from the
 *   store but never bound to the initiating browser (no `sessionBinding` at
 *   `authorize`). Off by default: a stored flow found by `state` alone can be
 *   finished by anyone holding the callback URL (login CSRF).
 * @property {ResolvedProvider[]} providers         provider descriptors from `./providers/*`
 *
 * @typedef {Object} SessionStore  the flow-session store contract
 * @property {(key: string, value: string, ttlMs: number) => unknown} set   store `value` under `key` for `ttlMs`
 *   milliseconds (Redis: `SET key value PX ttlMs`); may return a promise
 * @property {(key: string) => (string | null | undefined) | Promise<string | null | undefined>} get
 * @property {(key: string) => unknown} delete
 * @property {(key: string) => (string | null | undefined) | Promise<string | null | undefined>} [consume]
 *   optional atomic read-and-delete (Redis `GETDEL`): returns the value and removes it in one step, or
 *   null / undefined when there is none. When present, `callback` redeems the session with it, so two
 *   concurrent callbacks with the same `state` cannot both succeed; without it `get` + `delete` is used
 *   and a race can redeem one flow twice
 *
 * @typedef {import('./providers/_base.js').ResolvedProvider} ResolvedProvider
 */

/**
 * @param {OAuthConfig} config
 */
export function createOAuth(config) {
  if (!isObject(config)) {
    throw invalidArgument('createOAuth requires a config object');
  }
  const { baseUrl, callback, store, security = {}, providers } = config;

  if (!isArray(providers) || providers.length === 0) {
    throw invalidArgument('createOAuth requires a non-empty providers array');
  }
  if (store !== undefined && !isStoreShaped(store, ['set', 'get', 'delete'])) {
    throw invalidArgument('store must expose set / get / delete');
  }
  // A Map ignores ttlMs, and the login route writes one entry per anonymous
  // request: memory would grow without bound.
  if (store instanceof Map) {
    throw invalidArgument(
      'a Map cannot be the flow store: it never expires its entries; pass a store whose set(key, value, ttlMs) ' +
        'drops the entry after ttlMs (Redis SET … PX, or a TTL cache)',
    );
  }

  const maxAuthAgeMs = parseDuration(security.maxAuthAge ?? DEFAULT_MAX_AUTH_AGE);
  const clockTolerance = security.clockTolerance;
  if (clockTolerance !== undefined) {
    parseClockToleranceSeconds(clockTolerance, 'security.clockTolerance');
  }
  const allowUnboundStore = security.allowUnboundStore === true;
  const unverifiedEmail = security.unverifiedEmail ?? 'omit';
  if (!['omit', 'warn', 'reject'].includes(unverifiedEmail)) {
    throw invalidArgument(
      `security.unverifiedEmail must be 'omit', 'warn' or 'reject'; got ${JSON.stringify(unverifiedEmail)}`,
    );
  }

  /** @type {Map<string, ResolvedProvider & { _redirectUri: string }>} */
  const registry = new Map();
  for (const provider of providers) {
    if (!isObject(provider) || provider.__oauth2Provider !== true) {
      throw invalidArgument('every entry in providers must come from a provider preset');
    }
    if (registry.has(provider.id)) {
      throw invalidArgument(
        `duplicate provider id ${JSON.stringify(provider.id)} — pass an { id } override to disambiguate`,
      );
    }
    // Copy: the descriptor belongs to the caller and may feed several hubs, so
    // per-hub state (redirect URI, endpoint / JWKS caches) stays on our entry.
    const redirectUri = resolveRedirectUri(baseUrl, callback, provider.id, provider.redirectUriOverride);
    registry.set(provider.id, { ...provider, _redirectUri: redirectUri });
  }

  /**
   * @param {string} name
   * @returns {ResolvedProvider & { _redirectUri: string }}
   */
  function getProvider(name) {
    const provider = registry.get(name);
    if (!provider) {
      throw invalidArgument(`unknown provider ${JSON.stringify(name)}`);
    }
    return provider;
  }

  return {
    /** How long a flow session is accepted, in ms (`security.maxAuthAge`). */
    maxAuthAgeMs,

    /** Whether the hub has a flow store (`config.store`). */
    hasStore: store !== undefined,

    /**
     * Begin the flow. Returns the authorization `url` to redirect to and
     * an opaque `session` string to stash (cookie / store). When a store
     * is configured the session is also persisted keyed by `state`, unless
     * `persist: false` says the caller carries it itself (a cookie, a
     * client).
     *
     * @param {string} name
     * @param {{ scope?: string[], sessionBinding?: string, params?: Record<string,string>, persist?: boolean }} [options]
     */
    async authorize(name, options = {}) {
      const provider = getProvider(name);
      const { url, session, warnings } = await buildAuthorization(provider, {
        redirectUri: provider._redirectUri,
        scope: options.scope,
        sessionBinding: options.sessionBinding,
        params: options.params,
      });
      const serialized = serializeSession(session);
      if (store && options.persist !== false) {
        await store.set(session.state, serialized, maxAuthAgeMs);
      }
      return { url, session: serialized, warnings };
    },

    /**
     * Complete the flow. Provide the `session` returned by `authorize`,
     * or rely on the configured store to look it up by `query.state`.
     *
     * @param {string} name
     * @param {Record<string, unknown>} query   the callback query params
     * @param {{ session?: string, sessionBinding?: string }} [options]
     */
    async callback(name, query, options = {}) {
      const provider = getProvider(name);
      const session = await loadSession(query, options);
      if (!session.sessionBinding && !options.session && !allowUnboundStore) {
        throw new OAuth2Error(
          ErrorCode.SESSION_MISMATCH,
          'the stored flow session is not bound to a browser: pass `sessionBinding` to authorize() and callback() ' +
            '(or set security.allowUnboundStore)',
        );
      }
      return handleCallback(provider, {
        redirectUri: provider._redirectUri,
        query: query ?? {},
        session,
        sessionBinding: options.sessionBinding,
        clockTolerance,
        unverifiedEmail,
      });
    },

    /**
     * Exchange a refresh token for a fresh access token (RFC 6749 §6).
     *
     * An `id_token` in the answer is verified as at login (OIDC Core
     * §12.2): the provider's signature, `iss`, `aud`, `exp` / `iat`, and
     * `at_hash` with the new access token. No nonce: a refresh carries none.
     * Pass the `sub` of the original login to require the same user.
     *
     * @param {string} name
     * @param {string} refreshToken
     * @param {{ sub?: string }} [options]
     * @returns {Promise<Record<string, unknown>>}
     */
    async refresh(name, refreshToken, options = {}) {
      if (!isNonEmptyString(refreshToken)) {
        throw invalidArgument('refresh requires a refresh token');
      }
      const provider = getProvider(name);
      const ep = await resolveEndpoints(provider);
      const tokens = await tokenEndpointRequest(
        provider,
        ep.tokenEndpoint,
        { grant_type: 'refresh_token', refresh_token: refreshToken },
        ErrorCode.TOKEN_EXCHANGE_FAILED,
      );
      // The same checks as the code exchange: a 200 with `error`, no
      // access token, or a token type other than bearer is not a token set.
      assertTokenResponse(provider, tokens);
      if (provider.def.kind === 'oidc' && tokens.id_token !== undefined) {
        const { claims } = await verifyIdToken(/** @type {string} */ (tokens.id_token), {
          jwks: /** @type {import('./internal/id-token.js').JwksResolver} */ (provider._jwks),
          issuer: /** @type {string} */ (ep.issuer),
          clientId: provider.clientId,
          clockTolerance,
          algs: provider.def.idTokenAlgs ?? DEFAULT_ID_TOKEN_ALGS,
          requireAtHash: provider.def.requireAtHash,
          maxAge: provider.def.idTokenMaxAge,
          accessToken: isNonEmptyString(tokens.access_token) ? tokens.access_token : undefined,
        });
        if (options?.sub !== undefined && claims.sub !== options.sub) {
          throw new OAuth2Error(ErrorCode.SUB_MISMATCH, 'the refreshed id_token names another user');
        }
      }
      return tokens;
    },

    /**
     * Revoke an access or refresh token (RFC 7009).
     *
     * @param {string} name
     * @param {string} token
     * @param {string} [tokenTypeHint]  `'access_token'` | `'refresh_token'`
     * @returns {Promise<Record<string, unknown>>}
     */
    async revoke(name, token, tokenTypeHint) {
      if (!isNonEmptyString(token)) {
        throw invalidArgument('revoke requires a token');
      }
      const provider = getProvider(name);
      const ep = await resolveEndpoints(provider);
      if (!isNonEmptyString(ep.revocationEndpoint)) {
        throw invalidArgument(`provider ${name} has no revocation endpoint`);
      }
      /** @type {Record<string,string>} */
      const body = { token };
      if (isNonEmptyString(tokenTypeHint)) {
        body.token_type_hint = tokenTypeHint;
      }
      const answer = await tokenEndpointRequest(provider, ep.revocationEndpoint, body, ErrorCode.TOKEN_EXCHANGE_FAILED);
      assertNoErrorMember(provider, answer, 'revocation endpoint');
      return answer;
    },

    /** @returns {string[]} the registered provider ids */
    get providers() {
      return [...registry.keys()];
    },

    /**
     * The HTTP method the provider delivers its callback with: `'POST'` for
     * `response_mode=form_post` (Apple), `'GET'` otherwise, including for an
     * unknown name. A POST callback's form body is the `query` of `callback()`.
     *
     * @param {string} name
     * @returns {'GET'|'POST'}
     */
    callbackMethod(name) {
      return registry.get(name)?.def.authorizationParams?.response_mode === 'form_post' ? 'POST' : 'GET';
    },

    /** @param {string} name @returns {boolean} */
    has(name) {
      return registry.has(name);
    },
  };

  /**
   * @param {Record<string, unknown>} query
   * @param {{ session?: string, sessionBinding?: string }} options
   * @returns {Promise<import('./internal/session.js').FlowSession>}
   */
  async function loadSession(query, options) {
    if (isNonEmptyString(options.session)) {
      const session = assertFresh(deserializeSession(options.session));
      // A copy authorize() stored is spent too: it must not outlive the flow.
      if (store) {
        await store.delete(session.state);
      }
      return session;
    }
    if (store) {
      const key = query?.state;
      if (!isNonEmptyString(key)) {
        throw new OAuth2Error(ErrorCode.MISSING_STATE, 'callback has no `state` to look the session up by');
      }
      const stored = await store.get(key);
      if (!isNonEmptyString(stored)) {
        throw new OAuth2Error(ErrorCode.STATE_MISMATCH, 'no stored session for this `state` (expired or replayed)');
      }
      const session = deserializeSession(stored);
      // `state` is in a URL anyone can hand on: a callback from another
      // browser is refused before it can consume the flow it names.
      assertSessionBinding(session, options.sessionBinding);
      // Single-use: consume the stored session so a replayed callback fails.
      if (isFunction(store.consume)) {
        // Atomic redeem: of two concurrent callbacks only one gets the value.
        const claimed = await store.consume(key);
        if (!isNonEmptyString(claimed)) {
          throw new OAuth2Error(ErrorCode.STATE_MISMATCH, 'no stored session for this `state` (expired or replayed)');
        }
      } else {
        await store.delete(key);
      }
      return assertFresh(session);
    }
    throw new OAuth2Error(ErrorCode.MISSING_STATE, 'no session provided and no store configured');
  }

  /**
   * Reject a session older than `maxAuthAge`. A configured store expires
   * its own entries, but a client-held session (cookie / `api` mode) has no
   * server TTL — without this check a captured session replays forever. A
   * session without a numeric `createdAt` has no age to check and counts as
   * expired: `authorize` always sets one.
   *
   * @param {import('./internal/session.js').FlowSession} session
   * @returns {import('./internal/session.js').FlowSession}
   */
  function assertFresh(session) {
    if (!isNumber(session.createdAt) || Date.now() - session.createdAt > maxAuthAgeMs) {
      throw new OAuth2Error(
        ErrorCode.SESSION_EXPIRED,
        'the authorization flow session has expired (max auth age exceeded)',
      );
    }
    return session;
  }
}
