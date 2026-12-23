/**
 * Fastify adapter for the `@exortek/oidc` OpenID Provider add-ons.
 *
 *   import Fastify from 'fastify';
 *   import { createProvider } from '@exortek/oidc/provider';
 *   import { oidcProviderPlugin } from '@exortek/oidc/provider/fastify';
 *
 *   const app = Fastify();
 *   await app.register(oidcProviderPlugin, { provider: createProvider({ ... }) });
 *
 * `fastify-plugin` is an OPTIONAL peer — pulled from `@exortek/shared`'s
 * bundled `definePlugin` so the routes register at the app's top level
 * without a hard dependency on the npm package.
 */
import { definePlugin, toRawRequest } from '@exortek/shared/fastify-adapter';
import { isFunction, isObject } from '@exortek/shared/predicates';

import { pathOf, sendFastifyResponse } from '@exortek/shared/http';
import { invalidArgument } from '../internal/guards.js';
import { serverError } from '../internal/http-io.js';
import { providerRoutes } from './routes.js';

/**
 * Adapt a framework-agnostic provider handler to a Fastify route handler.
 *
 * @param {(raw: object) => (object | Promise<object>)} handler
 */
function adapt(handler) {
  return async function oidcFastifyRoute(/** @type {any} */ request, /** @type {any} */ reply) {
    let out;
    try {
      out = await handler(toRawRequest(request));
    } catch {
      out = serverError();
    }
    // Return the reply so Fastify does not send again while slow `onSend`
    // hooks still hold the response.
    return sendFastifyResponse(reply, /** @type {import('../internal/http-io.js').OidcResponse} */ (out));
  };
}

/**
 * @param {any} fastify
 * @param {{ provider: ReturnType<import('./index.js').createProvider>, basePath?: string }} options
 */
async function oidcProviderPluginFn(fastify, options) {
  const provider = options?.provider;
  if (!isObject(provider) || !isFunction(provider.discoveryHandler)) {
    throw invalidArgument('oidcProviderPlugin requires { provider } from createProvider()');
  }
  const base = options.basePath ?? '';
  for (const { method, path, handler } of Object.values(providerRoutes(provider))) {
    fastify.route({ method, url: `${base}${pathOf(path)}`, handler: adapt(handler) });
  }
}

export const oidcProviderPlugin = definePlugin(oidcProviderPluginFn, '@exortek/oidc-provider');
