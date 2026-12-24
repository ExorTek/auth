/**
 * Express adapter for the RP social-login flow. Serves either a
 * browser-redirect flow (`mode: 'web'`, the default) or a JSON flow for
 * mobile / SPA / CLI clients (`mode: 'api'`) — same `createOAuth` core,
 * different transport.
 *
 * Two ways to use it — pick whichever fits how you like to route:
 *
 *   import { oauthLogin, mountOAuthLogin } from '@exortek/oauth2/express';
 *
 *   // (a) Handlers you drop into your OWN routes (passport-style):
 *   const login = oauthLogin({ oauth, cookie: { secret }, onSuccess });
 *   app.get('/auth/:provider', login.start);
 *   app.get('/auth/:provider/callback', login.callback);
 *   app.post('/auth/:provider/callback', login.callback); // form_post providers (Apple)
 *
 *   // (b) One call that registers both routes for you (batteries included):
 *   mountOAuthLogin(app, { oauth, cookie: { secret }, onSuccess });
 *
 * Web mode needs `onSuccess` (or `attach` plus a handler after it): without
 * either the constructor throws, since the callback would end in a 404.
 *
 * `mountOAuthLogin` is just sugar over `oauthLogin` + `app.get/post`. Both
 * take the same config; `mode: 'api'` swaps the browser redirect for a
 * JSON flow (POST) for mobile / SPA / CLI clients.
 *
 * The security (PKCE / state / nonce / `iss` / COAT binding) lives in the
 * core; the adapter only moves the session and shapes the response. The
 * callback route MUST sit at the `callback` template given to createOAuth.
 */
import { appendSetCookieExpress } from '@exortek/shared/http';
import { isFunction, isNonEmptyString, isObject } from '@exortek/shared/predicates';

import { claimPostCallback, createLoginFlow, needsPostCallback, errorAnswer } from './core.js';
import { invalidArgument } from '../internal/guards.js';

/**
 * Build the `{ start, callback }` Express handlers for the login flow —
 * mount them on your own routes. `method` tells you which verb to use
 * (`'get'` for web, `'post'` for api), and `loginPath` / `callbackPath`
 * are the defaults if you want them.
 *
 * @param {import('./core.js').LoginConfig} config
 * @returns {{ start: Function, callback: Function, method: 'get'|'post', loginPath: string, callbackPath: string }}
 */
export function oauthLogin(config) {
  const flow = createLoginFlow(config);
  const cfg = flow.config;
  // A web login must say where it goes: `onSuccess`, or an explicit
  // `attach` that hands the result on to the next handler as req[attach].
  if (cfg.mode === 'web' && !isFunction(cfg.onSuccess) && !(isObject(config) && isNonEmptyString(config.attach))) {
    throw invalidArgument('web mode needs onSuccess (or attach, to hand the result on to the next handler)');
  }
  return {
    start: settled(async (req, res, next) =>
      send(cfg, await flow.start({ provider: req.params.provider }), req, res, next),
    ),
    callback: settled(async (req, res, next) => {
      const outcome = await flow.callback({
        provider: req.params.provider,
        method: req.method,
        query: req.query,
        body: req.body,
        contentType: req.headers?.['content-type'],
        cookieHeader: req.headers?.cookie,
        form: req,
      });
      if (outcome.type === 'error' && req.method === 'POST' && req.complete === false) {
        // The body was refused before it was read to the end (over the cap):
        // close the connection after the answer instead of reading the rest.
        res.setHeader('connection', 'close');
      }
      return send(cfg, outcome, req, res, next);
    }),
    method: cfg.mode === 'api' ? 'post' : 'get',
    loginPath: cfg.loginPath,
    callbackPath: cfg.callbackPath,
  };
}

/**
 * Register the login + callback routes on an Express app / router — the
 * one-call form of {@link oauthLogin}.
 *
 * @param {import('@exortek/shared/types').ExpressAppLike} app
 * @param {import('./core.js').LoginConfig} config
 */
export function mountOAuthLogin(app, config) {
  const { start, callback, method, loginPath, callbackPath } = oauthLogin(config);
  const postCallback = method === 'post' || needsPostCallback(config);
  if (postCallback) {
    claimPostCallback(app, callbackPath);
  }
  app[method](callbackPath, callback);
  if (method !== 'post' && postCallback) {
    app.post(callbackPath, callback);
  }
  app[method](loginPath, start);
}

// SEND

/**
 * Wrap an async handler so it never hands a rejected promise to the router:
 * Express 4 ignores the promise a handler returns, so a rejection left in it
 * is unhandled and ends the process. Whatever escapes goes to `next(err)`.
 *
 * @param {(req: any, res: any, next: Function) => Promise<unknown>} handler
 * @returns {(req: any, res: any, next: Function) => Promise<void>}
 */
function settled(handler) {
  return async (req, res, next) => {
    try {
      await handler(req, res, next);
    } catch (err) {
      next(err);
    }
  };
}

/**
 * Apply a {@link import('./core.js').LoginOutcome} to an Express response.
 *
 * @param {ReturnType<typeof createLoginFlow>['config']} cfg
 * @param {import('./core.js').LoginOutcome} outcome
 * @param {any} req @param {any} res @param {Function} next
 * @returns {Promise<unknown>}  an error thrown by `onError` rejects it; {@link settled} passes it to `next`
 */
async function send(cfg, outcome, req, res, next) {
  for (const [name, value] of Object.entries(outcome.headers)) {
    res.setHeader(name, value);
  }
  for (const cookie of outcome.setCookies) {
    appendSetCookieExpress(res, cookie);
  }
  if (outcome.type === 'redirect') {
    return res.redirect(outcome.location);
  }
  if (outcome.type === 'json') {
    return res.json(outcome.json);
  }
  if (outcome.type === 'error') {
    return onError(cfg, req, res, outcome.error, next);
  }
  try {
    if (isFunction(cfg.onSuccess)) {
      // Awaited, so an async onSuccess that rejects reaches onError too.
      return await cfg.onSuccess({ req, res, .../** @type {import('./core.js').LoginResult} */ (outcome.result) });
    }
    // api: the client receives the resolved identity; web: attach and continue.
    if (cfg.mode === 'api') {
      return res.json(outcome.json);
    }
    req[cfg.attach] = outcome.result;
    return next();
  } catch (err) {
    return onError(cfg, req, res, err, next);
  }
}

/**
 * @param {import('./core.js').ResolvedLoginConfig} cfg
 * @param {any} req @param {any} res @param {unknown} err @param {Function} next
 */
function onError(cfg, req, res, err, next) {
  if (isFunction(cfg.onError)) {
    return cfg.onError({ req, res, error: err });
  }
  if (cfg.mode !== 'api') {
    return next(err);
  }
  // An api client expects JSON; the same body the Fastify adapter sends.
  const { status, body } = errorAnswer(err);
  return res.status(status).json(body);
}
