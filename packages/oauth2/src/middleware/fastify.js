/**
 * Fastify adapter for the RP social-login flow. Serves a browser-redirect
 * flow (`mode: 'web'`, default) or a JSON flow for mobile / SPA / CLI
 * clients (`mode: 'api'`) — same `createOAuth` core, different transport.
 *
 *   import { oauthLoginPlugin } from '@exortek/oauth2/fastify';
 *   await app.register(oauthLoginPlugin, { oauth, cookie: { secret }, onSuccess: ({ request, reply, user }) => {...} });
 *   // API mode next to web mode needs its own paths: both take a POST callback
 *   // once a form_post provider (Apple) is on the hub.
 *   await app.register(oauthLoginPlugin, {
 *     oauth, mode: 'api', secret, loginPath: '/api/auth/:provider', callbackPath: '/api/auth/:provider/callback',
 *   });
 *
 * A Fastify route handler must produce the reply, so `onSuccess` is where
 * the app takes over; web mode requires it. Without it, api mode answers
 * `{ user, warnings, provider }` (never the tokens, never `user.raw`). The
 * `callbackPath` MUST equal the `callback` template given to createOAuth.
 */
import { definePlugin } from '@exortek/shared/fastify-adapter';
import { appendSetCookieFastify } from '@exortek/shared/http';
import { isFunction } from '@exortek/shared/predicates';

import { claimPostCallback, createLoginFlow, needsPostCallback, errorAnswer, MAX_FORM_BODY_BYTES } from './core.js';
import { invalidArgument } from '../internal/guards.js';

/**
 * @param {any} fastify
 * @param {import('./core.js').LoginConfig} options
 */
async function oauthLoginPluginFn(fastify, options) {
  const { start, callback, method, loginPath, callbackPath } = oauthLogin(options);
  if (method === 'post' || needsPostCallback(options)) {
    claimPostCallback(fastify, callbackPath);
  }
  // Route-scoped only: this plugin registers two endpoints and nothing
  // app-wide — no global hook or error handler that would run on (or
  // hijack) the rest of the backend's requests.
  fastify[method](loginPath, start);
  fastify[method](callbackPath, callback);
  if (needsPostCallback(options)) {
    // A child scope, so the parser swap never touches the app's own routes.
    await fastify.register(async (/** @type {any} */ child) => {
      child.removeAllContentTypeParsers();
      child.addContentTypeParser(
        'application/x-www-form-urlencoded',
        { parseAs: 'string', bodyLimit: MAX_FORM_BODY_BYTES },
        (
          /** @type {any} */ _request,
          /** @type {any} */ body,
          /** @type {(err: null, body: unknown) => void} */ done,
        ) => done(null, body),
      );
      child.post(callbackPath, callback);
    });
  }
}

/**
 * Build the `{ start, callback }` Fastify handlers for the login flow —
 * register them on your own routes instead of the whole plugin:
 *
 *   const login = oauthLogin({ oauth, cookie: { secret } });
 *   app.get('/auth/:provider', login.start);
 *   app.get('/auth/:provider/callback', login.callback);
 *   app.post('/auth/:provider/callback', login.callback); // form_post providers (Apple),
 *                                                         // needs an urlencoded parser (@fastify/formbody)
 *
 * @param {import('./core.js').LoginConfig} config
 * @returns {{ start: Function, callback: Function, method: 'get'|'post', loginPath: string, callbackPath: string }}
 */
export function oauthLogin(config) {
  const flow = createLoginFlow(config);
  const cfg = flow.config;
  // A Fastify handler must produce the reply: a web login without onSuccess
  // would answer the browser with JSON and leave it there.
  if (cfg.mode === 'web' && !isFunction(cfg.onSuccess)) {
    throw invalidArgument('web mode needs onSuccess to answer the browser after a login');
  }
  return {
    start: async (/** @type {any} */ request, /** @type {any} */ reply) =>
      send(cfg, await flow.start({ provider: request.params.provider }), request, reply),
    callback: async (/** @type {any} */ request, /** @type {any} */ reply) => {
      const outcome = await flow.callback({
        provider: request.params.provider,
        method: request.method,
        query: request.query,
        body: request.body,
        contentType: request.headers?.['content-type'],
        cookieHeader: request.headers.cookie,
        form: { headers: request.headers, body: request.body },
      });
      return send(cfg, outcome, request, reply);
    },
    method: cfg.mode === 'api' ? 'post' : 'get',
    loginPath: cfg.loginPath,
    callbackPath: cfg.callbackPath,
  };
}

/**
 * Apply a {@link import('./core.js').LoginOutcome} to a Fastify reply. Errors
 * are answered per route, without a global `setErrorHandler` that would
 * swallow the rest of the app's errors.
 *
 * @param {ReturnType<typeof createLoginFlow>['config']} cfg
 * @param {import('./core.js').LoginOutcome} outcome
 * @param {any} request @param {any} reply
 */
async function send(cfg, outcome, request, reply) {
  reply.headers(outcome.headers);
  for (const cookie of outcome.setCookies) {
    appendSetCookieFastify(reply, cookie);
  }
  if (outcome.type === 'redirect') {
    return reply.redirect(outcome.location);
  }
  if (outcome.type === 'json') {
    return reply.send(outcome.json);
  }
  if (outcome.type === 'error') {
    return onError(cfg, request, reply, outcome.error);
  }
  try {
    if (isFunction(cfg.onSuccess)) {
      return await cfg.onSuccess({
        request,
        reply,
        .../** @type {import('./core.js').LoginResult} */ (outcome.result),
      });
    }
    return reply.send(outcome.json);
  } catch (error) {
    return onError(cfg, request, reply, error);
  }
}

/**
 * @param {ReturnType<typeof createLoginFlow>['config']} cfg
 * @param {any} request @param {any} reply @param {any} error
 */
function onError(cfg, request, reply, error) {
  if (isFunction(cfg.onError)) {
    return cfg.onError({ request, reply, error });
  }
  const { status, body } = errorAnswer(error);
  if (status >= 500) {
    // The response no longer says what failed, so the server log has to.
    request.log?.error({ err: error }, 'oauth2 login failed');
  }
  return reply.status(status).send(body);
}

export const oauthLoginPlugin = definePlugin(oauthLoginPluginFn, '@exortek/oauth2-login');
