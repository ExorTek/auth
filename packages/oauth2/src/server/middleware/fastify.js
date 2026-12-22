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
 * bundled `fastifyPlugin` so the routes register at the app's top level
 * (no encapsulation) without a hard dependency on the npm package.
 */
import { fastifyPlugin } from '@exortek/shared/fastify-plugin';
import { pathOf, sendFastifyResponse } from '@exortek/shared/http';
import { isFunction, isObject } from '@exortek/shared/predicates';

import { errorResponse } from '../response.js';

/**
 * @typedef {Object} OAuth2ServerPluginOptions
 * @property {ReturnType<import('../index.js').createServer>} server
 * @property {string} [basePath='']
 * @property {boolean} [openidConfiguration]  force (true) or suppress (false) `/.well-known/openid-configuration`; by default an OpenID Provider serves it unless an `@exortek/oidc` provider owns it
 */

/**
 * Whether to serve `/.well-known/openid-configuration`: only for an OpenID
 * Provider, and not when an `@exortek/oidc` provider has claimed the path.
 *
 * @param {any} server
 * @param {boolean | undefined} override
 */
function serveOpenidConfiguration(server, override) {
  if (typeof override === 'boolean') {
    return override;
  }
  return server?._config?.oidcEnabled === true && server._config.oidcDiscoveryClaimed !== true;
}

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
  // Mount each endpoint at the path portion of its configured URL so a
  // custom `endpoints` override stays consistent with the advertised
  // metadata and the DPoP `htu` the core validates against.
  const p = endpointPaths(server);

  const route = (
    /** @type {string} */ method,
    /** @type {string} */ path,
    /** @type {Parameters<typeof adapt>[0]} */ handler,
  ) => {
    fastify.route({
      method,
      url: `${base}${path}`,
      handler: adapt(handler),
    });
  };

  route('GET', '/.well-known/oauth-authorization-server', server.metadata);
  // `/.well-known/openid-configuration` is served only when this server is
  // an OpenID Provider (an id_token signer is configured) — a plain OAuth
  // 2.1 AS must not advertise an OIDC discovery document it can't back.
  if (serveOpenidConfiguration(server, options.openidConfiguration)) {
    route('GET', '/.well-known/openid-configuration', server.metadata);
  }
  // RFC 6749 §3.1 allows POST; OIDC Core §3.1.2.1 requires it of an OpenID Provider.
  route('GET', p.authorization, server.authorize);
  route('POST', p.authorization, server.authorize);
  route('POST', p.token, server.token);
  route('POST', p.revocation, server.revoke);
  route('POST', p.introspection, server.introspect);
  route('POST', p.par, server.par);
  route('POST', p.deviceAuthorization, server.deviceAuthorization);
  // Dynamic client registration (RFC 7591) — only when enabled.
  if (server?._config?.registrationEnabled === true) {
    route('POST', p.registration, server.register);
  }
}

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
 * @returns {{ metadata: Function, authorize: Function, token: Function, revoke: Function, introspect: Function, par: Function, deviceAuthorization: Function, register: Function }}
 */
export function oauth2Handlers(server) {
  return {
    metadata: adapt(server.metadata),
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
 * The path portion of each configured endpoint URL, so the plugin mounts
 * exactly where the metadata says the endpoint lives.
 *
 * @param {ReturnType<import('../index.js').createServer>} server
 * @returns {Record<string, string>}
 */
function endpointPaths(server) {
  const endpoints = server?._config?.endpoints ?? {};
  /** @type {Record<string, string>} */
  const out = {};
  for (const [key, url] of Object.entries(endpoints)) {
    out[key] = pathOf(url);
  }
  return out;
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
      out = await handler({
        method: request.method,
        url: request.url,
        headers: request.headers,
        ip: request.ip,
        query: request.query,
        body: request.body,
        clientCertificate: /** @type {Record<string, unknown> | undefined} */ (readPeerCertificate(request)),
        clientCertificateAuthorized: peerCertificateAuthorized(request),
      });
    } catch (err) {
      out = errorResponse(err);
    }
    // The core has already serialized the body (JSON string / empty), so
    // Fastify does not re-encode it.
    sendFastifyResponse(reply, out);
  };
}

/**
 * @param {any} request
 * @returns {object | undefined}
 */
function readPeerCertificate(request) {
  const socket = request.socket ?? request.raw?.socket;
  if (socket && isFunction(socket.getPeerCertificate)) {
    const cert = socket.getPeerCertificate(true);
    return cert && Object.keys(cert).length > 0 ? cert : undefined;
  }
  return undefined;
}

/**
 * Whether the TLS layer verified the client certificate against the
 * server's trusted CAs. A listener run with `rejectUnauthorized: false`
 * (needed for `self_signed_tls_client_auth`) still accepts unverified
 * certificates, so `tls_client_auth` must not trust the subject DN alone.
 *
 * @param {any} request
 * @returns {boolean}
 */
function peerCertificateAuthorized(request) {
  const socket = request.socket ?? request.raw?.socket;
  return socket?.authorized === true;
}

export const oauth2ServerPlugin = fastifyPlugin(oauth2ServerPluginFn, {
  fastify: '>=4',
  name: '@exortek/oauth2-server',
});
