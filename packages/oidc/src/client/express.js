/**
 * Express adapter for the `@exortek/oidc` relying-party login flow.
 *
 *   import { mountOidcLogin } from '@exortek/oidc/client/express';
 *
 *   mountOidcLogin(app, {
 *     client,                       // from createClient(...)
 *     cookie: { secret: process.env.OIDC_COOKIE_SECRET }, // required: seals the flow cookie
 *     onSuccess: ({ res, idToken, claims, userinfo }) => { ... res.redirect('/'); },
 *   });
 *
 * A browser-redirect flow: `start` sends the user to the OP with the flow
 * session stashed in a short-lived cookie; `callback` reads it back, runs
 * `client.handleCallback`, and hands the result to `onSuccess`. API / SPA /
 * mobile clients can call `client.authorize` / `client.handleCallback`
 * directly instead.
 */
import { parseCookies, serialiseCookie } from '@exortek/shared/cookie';
import { appendSetCookieExpress } from '@exortek/shared/http';
import { isFunction, isObject } from '@exortek/shared/predicates';
import { sealFlowSession, openFlowSession } from '@exortek/oauth2';

import { invalidArgument } from '../internal/guards.js';
import {
  clearsFlowCookie,
  expireFlowCookie,
  missingFlowCookie,
  packFlow,
  resolveFlowCookie,
  unpackFlow,
} from './flow-cookie.js';

/**
 * @typedef {object} OidcLoginConfig
 * @property {ReturnType<import('./index.js').createClient>} client
 * @property {{ secret: string, seal?: 'sign' | 'jwe', name?: string, path?: string, maxAge?: number, secure?: boolean, sameSite?: string }} cookie  `secret` seals the flow session; the default name is `__Host-oidc_flow` when Secure and Path=/.
 * @property {(ctx: import('./index.js').OidcCallbackResult & { req: any, res: any }) => unknown} [onSuccess]  called with `{ req, res, ...result }`; default 204.
 * @property {(ctx: { req: any, res: any, error: unknown }) => unknown} [onError]  default `next(error)`.
 * @property {(req: any) => object} [authorizeOptions]  per-request options passed to `client.authorize`.
 */

/**
 * Build the `{ start, callback }` Express handlers — mount them on your own
 * routes.
 *
 * @param {OidcLoginConfig} config
 * @returns {{ start: Function, callback: Function }}
 */
export function oidcLogin(config) {
  if (!isObject(config) || !isObject(config.client) || !isFunction(config.client.authorize)) {
    throw invalidArgument('oidcLogin requires { client } from createClient()');
  }
  const client = config.client;
  const flowCookie = resolveFlowCookie(config.cookie, 'oidcLogin');
  const { name: cookieName, options: cookieOptions, secret, seal } = flowCookie;
  const clear = /** @param {any} res */ res => appendSetCookieExpress(res, expireFlowCookie(flowCookie));

  return {
    start: settled(start),
    callback: settled(callback),
  };

  /**
   * @param {any} req
   * @param {any} res
   * @param {any} next
   */
  async function start(req, res, next) {
    try {
      const options = isFunction(config.authorizeOptions) ? config.authorizeOptions(req) : {};
      // The cookie carries the session; a store on the client is not needed.
      const { url, session } = await client.authorize({ ...options, persist: false });
      const sealed = await sealFlowSession(packFlow(session, options), { secret, seal });
      appendSetCookieExpress(res, serialiseCookie(cookieName, sealed, cookieOptions));
      res.redirect(url);
    } catch (err) {
      return onError(config, req, res, err, next);
    }
  }

  /**
   * @param {any} req
   * @param {any} res
   * @param {any} next
   */
  async function callback(req, res, next) {
    try {
      const carried = parseCookies(req.headers.cookie)[cookieName];
      const opened = await openFlowSession(carried, { secret, seal });
      if (!opened) {
        throw missingFlowCookie();
      }
      const { session, maxAge, acrValues } = unpackFlow(opened);
      const result = await client.handleCallback(req.query, { session, maxAge, acrValues });
      clear(res);
      if (isFunction(config.onSuccess)) {
        // Awaited, so an async onSuccess that rejects reaches onError too.
        return await config.onSuccess({ req, res, ...result });
      }
      res.status(204).end();
    } catch (err) {
      // onSuccess may have answered before it failed; headers are final then.
      if (!res.headersSent && clearsFlowCookie(err)) {
        clear(res);
      }
      return onError(config, req, res, err, next);
    }
  }
}

/**
 * Wrap an async handler so it never hands a rejected promise to the router:
 * Express 4 ignores the promise a handler returns, so a rejection left in it
 * is unhandled and ends the process. Whatever escapes goes to `next(err)`.
 *
 * @param {(req: any, res: any, next: any) => Promise<unknown>} handler
 * @returns {(req: any, res: any, next: any) => Promise<void>}
 */
function settled(handler) {
  return async (req, res, next) => {
    try {
      await handler(req, res, next);
    } catch (err) {
      if (!isFunction(next)) {
        throw err;
      }
      next(err);
    }
  };
}

/**
 * Register the login + callback routes on an Express app / router.
 *
 * @param {import('@exortek/shared/types').ExpressAppLike} app
 * @param {OidcLoginConfig & { loginPath?: string, callbackPath?: string }} config
 */
export function mountOidcLogin(app, config) {
  const { start, callback } = oidcLogin(config);
  app.get(config.loginPath ?? '/login', start);
  app.get(config.callbackPath ?? '/callback', callback);
}

/**
 * @param {OidcLoginConfig} config
 * @param {any} req
 * @param {any} res
 * @param {unknown} err
 * @param {any} next
 */
function onError(config, req, res, err, next) {
  if (isFunction(config.onError)) {
    return config.onError({ req, res, error: err });
  }
  if (isFunction(next)) {
    return next(err);
  }
  throw err;
}
