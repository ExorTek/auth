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
 *   const login = oauthLogin({ oauth, cookie: { secret } });
 *   app.get('/auth/:provider', login.start);
 *   app.get('/auth/:provider/callback', login.callback);
 *   app.post('/auth/:provider/callback', login.callback); // form_post providers (Apple)
 *
 *   // (b) One call that registers both routes for you (batteries included):
 *   mountOAuthLogin(app, { oauth, cookie: { secret } });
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
import { isFunction, isInteger } from '@exortek/shared/predicates';

import { createLoginFlow, needsPostCallback } from './core.js';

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
  return {
    start: async (req, res, next) => send(cfg, await flow.start({ provider: req.params.provider }), req, res, next),
    callback: async (req, res, next) => {
      const outcome = await flow.callback({
        provider: req.params.provider,
        method: req.method,
        query: req.query,
        body: req.body,
        cookieHeader: req.headers?.cookie,
        form: req,
      });
      return send(cfg, outcome, req, res, next);
    },
    method: cfg.mode === 'api' ? 'post' : 'get',
    loginPath: cfg.loginPath,
    callbackPath: cfg.callbackPath,
  };
}

/**
 * Register the login + callback routes on an Express app / router — the
 * one-call form of {@link oauthLogin}.
 *
 * @param {any} app
 * @param {import('./core.js').LoginConfig} config
 */
export function mountOAuthLogin(app, config) {
  const { start, callback, method, loginPath, callbackPath } = oauthLogin(config);
  app[method](callbackPath, callback);
  if (needsPostCallback(config)) {
    app.post(callbackPath, callback);
  }
  app[method](loginPath, start);
}

// SEND

/**
 * Apply a {@link import('./core.js').LoginOutcome} to an Express response.
 *
 * @param {ReturnType<typeof createLoginFlow>['config']} cfg
 * @param {import('./core.js').LoginOutcome} outcome
 * @param {any} req @param {any} res @param {Function} next
 */
function send(cfg, outcome, req, res, next) {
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
      return cfg.onSuccess({ req, res, ...outcome.result });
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
  const error = /** @type {any} */ (err);
  const status = isInteger(error.status) ? error.status : 500;
  return res.status(status).json({ error: error.code ?? 'oauth_error', error_description: error.message });
}
