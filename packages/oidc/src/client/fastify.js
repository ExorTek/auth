/**
 * Fastify adapter for the `@exortek/oidc` relying-party login flow.
 *
 *   import { oidcLoginPlugin } from '@exortek/oidc/client/fastify';
 *
 *   await app.register(oidcLoginPlugin, {
 *     client,
 *     onSuccess: ({ reply, idToken, claims }) => reply.redirect('/'),
 *   });
 *
 * No `fastify-plugin` dependency: `definePlugin`, inlined from
 * `@exortek/shared`, stamps the plugin metadata so the routes register at
 * the app's top level.
 * A failed login goes to `onError({ request, reply, error })`; without it
 * the error reaches Fastify's error handler.
 *
 * API / SPA / mobile clients can call `client.authorize` /
 * `client.handleCallback` directly instead.
 */
import { definePlugin } from '@exortek/shared/fastify-adapter';
import { parseCookies, serialiseCookie } from '@exortek/shared/cookie';
import { appendSetCookieFastify } from '@exortek/shared/http';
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
 * @typedef {Omit<import('./express.js').OidcLoginConfig, 'onSuccess' | 'onError'> & {
 *   loginPath?: string,
 *   callbackPath?: string,
 *   onSuccess?: (ctx: import('./index.js').OidcCallbackResult & { request: any, reply: any }) => unknown,
 *   onError?: (ctx: { request: any, reply: any, error: unknown }) => unknown,
 * }} OidcLoginPluginOptions
 */

/**
 * @param {any} fastify
 * @param {OidcLoginPluginOptions} options
 */
async function oidcLoginPluginFn(fastify, options) {
  if (!isObject(options) || !isObject(options.client) || !isFunction(options.client.authorize)) {
    throw invalidArgument('oidcLoginPlugin requires { client } from createClient()');
  }
  const client = options.client;
  const flowCookie = resolveFlowCookie(options.cookie, 'oidcLoginPlugin');
  const { name: cookieName, options: cookieOptions, secret, seal } = flowCookie;

  /** @param {(request: any, reply: any) => unknown} handler */
  const guard = handler => async (/** @type {any} */ request, /** @type {any} */ reply) => {
    try {
      return await handler(request, reply);
    } catch (error) {
      if (isFunction(options.onError)) {
        return options.onError({ request, reply, error });
      }
      throw error;
    }
  };

  fastify.route({
    method: 'GET',
    url: options.loginPath ?? '/login',
    handler: guard(async (request, reply) => {
      const authorizeOptions = isFunction(options.authorizeOptions) ? options.authorizeOptions(request) : {};
      // The cookie carries the session; a store on the client is not needed.
      const { url, session } = await client.authorize({ ...authorizeOptions, persist: false });
      const sealed = await sealFlowSession(packFlow(session, authorizeOptions), { secret, seal });
      appendSetCookieFastify(reply, serialiseCookie(cookieName, sealed, cookieOptions));
      return reply.redirect(url);
    }),
  });

  fastify.route({
    method: 'GET',
    url: options.callbackPath ?? '/callback',
    handler: guard(async (request, reply) => {
      const clear = () => appendSetCookieFastify(reply, expireFlowCookie(flowCookie));
      let result;
      try {
        const carried = parseCookies(request.headers.cookie)[cookieName];
        const opened = await openFlowSession(carried, { secret, seal });
        if (!opened) {
          throw missingFlowCookie();
        }
        const { session, maxAge, acrValues } = unpackFlow(opened);
        result = await client.handleCallback(request.query, { session, maxAge, acrValues });
      } catch (error) {
        if (clearsFlowCookie(error)) {
          clear();
        }
        throw error;
      }
      clear();
      if (isFunction(options.onSuccess)) {
        return options.onSuccess({ request, reply, ...result });
      }
      return reply.status(204).send();
    }),
  });
}

export const oidcLoginPlugin = definePlugin(oidcLoginPluginFn, '@exortek/oidc-login');
