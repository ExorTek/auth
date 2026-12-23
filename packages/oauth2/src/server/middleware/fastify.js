/**
 * Fastify adapter for the `@exortek/oauth2` authorization server.
 *
 *   import Fastify from 'fastify';
 *   import { createServer, jwtIssuer } from '@exortek/oauth2/server';
 *   import { oauth2ServerPlugin } from '@exortek/oauth2/server/fastify';
 *
 *   const app = Fastify();
 *   await app.register(oauth2ServerPlugin, { server: createServer({ ... }) });
 *
 * `fastify-plugin` is an OPTIONAL peer — pulled from `@exortek/shared`'s
 * bundled `definePlugin` so the routes register at the app's top level
 * (no encapsulation) without a hard dependency on the npm package.
 */
import { definePlugin, toRawRequest } from '@exortek/shared/fastify-adapter';
import { sendFastifyResponse } from '@exortek/shared/http';
import { isFunction, isObject } from '@exortek/shared/predicates';

import { errorResponse } from '../response.js';
import { peerCertificateOf } from './peer-certificate.js';
import { markOpenidConfigurationMounted, serverRoutes } from './routes.js';

/**
 * @typedef {Object} OAuth2ServerPluginOptions
 * @property {ReturnType<import('../index.js').createServer>} server
 * @property {string} [basePath='']
 * @property {boolean} [openidConfiguration]  force (true) or suppress (false) `/.well-known/openid-configuration`; by default an OpenID Provider serves it unless an `@exortek/oidc` provider owns it
 */

/**
 * @param {any} fastify
 * @param {OAuth2ServerPluginOptions} options
 */
async function oauth2ServerPluginFn(fastify, options) {
  const server = options?.server;
  if (!isObject(server) || !isFunction(server.token)) {
    throw new TypeError('oauth2ServerPlugin requires { server } from createServer()');
  }
  const base = options.basePath ?? '';
  const routes = serverRoutes(server, options.openidConfiguration);
  /** @param {any} scope @param {typeof routes} list */
  const mount = (scope, list) => {
    for (const { method, path, handler } of list) {
      scope.route({ method, url: `${base}${path}`, handler: adapt(server[handler]) });
    }
  };
  // The token, revocation, introspection, PAR and device endpoints take form
  // bodies (RFC 6749 §3.2), which Fastify does not parse on its own: without a
  // parser every such request would be answered 415 before reaching us. When
  // the app has none, the POST routes get one in a child scope, leaving the
  // rest of the app untouched.
  if (isFunction(fastify.hasContentTypeParser) && !fastify.hasContentTypeParser(FORM_CONTENT_TYPE)) {
    mount(
      fastify,
      routes.filter(route => route.method !== 'POST'),
    );
    await fastify.register(async (/** @type {any} */ child) => {
      child.addContentTypeParser(
        FORM_CONTENT_TYPE,
        { parseAs: 'string' },
        (
          /** @type {any} */ _request,
          /** @type {string} */ body,
          /** @type {(err: null, body: unknown) => void} */ done,
        ) => done(null, body),
      );
      mount(
        child,
        routes.filter(route => route.method === 'POST'),
      );
    });
  } else {
    mount(fastify, routes);
  }
  markOpenidConfigurationMounted(server, options.openidConfiguration);
}

const FORM_CONTENT_TYPE = 'application/x-www-form-urlencoded';

/**
 * The per-endpoint Fastify handlers for an authorization server — register
 * them on your own routes instead of the whole plugin (symmetric with
 * `oauthLogin` on the RP side):
 *
 *   const oauth2 = oauth2Handlers(server);
 *   app.get('/authorize', oauth2.authorize);
 *   app.post('/token', oauth2.token);
 *
 * @param {ReturnType<import('../index.js').createServer>} server
 * @returns {{ metadata: Function, openidConfiguration: Function, authorize: Function, token: Function, revoke: Function, introspect: Function, par: Function, deviceAuthorization: Function, register: Function }}
 */
export function oauth2Handlers(server) {
  return {
    metadata: adapt(server.metadata),
    openidConfiguration: adapt(server.openidConfiguration),
    authorize: adapt(server.authorize),
    token: adapt(server.token),
    revoke: adapt(server.revoke),
    introspect: adapt(server.introspect),
    par: adapt(server.par),
    deviceAuthorization: adapt(server.deviceAuthorization),
    register: adapt(server.register),
  };
}

/**
 * @param {(raw: import('../request.js').RawRequest) => import('../response.js').ServerResponse | Promise<import('../response.js').ServerResponse>} handler
 */
function adapt(handler) {
  return async function oauth2FastifyRoute(/** @type {any} */ request, /** @type {any} */ reply) {
    // An unexpected throw is masked as `server_error` at the boundary
    // rather than surfaced to Fastify's default error serializer.
    let out;
    try {
      out = await handler({ ...toRawRequest(request), ...peerCertificateOf(request.socket ?? request.raw?.socket) });
    } catch (err) {
      out = errorResponse(err);
    }
    // The core has already serialized the body (JSON string / empty), so
    // Fastify does not re-encode it. Returning the reply tells Fastify the
    // handler has answered: otherwise it sends again while slow `onSend`
    // hooks still hold the response.
    return sendFastifyResponse(reply, out);
  };
}

export const oauth2ServerPlugin = definePlugin(oauth2ServerPluginFn, '@exortek/oauth2-server');
