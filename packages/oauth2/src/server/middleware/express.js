/**
 * Express adapter for the `@exortek/oauth2` authorization server.
 *
 *   import express from 'express';
 *   import { createServer, jwtIssuer } from '@exortek/oauth2/server';
 *   import { mountOAuth2Server } from '@exortek/oauth2/server/express';
 *
 *   const app = express();
 *   app.use(express.urlencoded({ extended: false }));
 *   const oauth = createServer({ ...  });
 *   mountOAuth2Server(app, oauth);
 *
 * The server core is framework-agnostic: it consumes a normalized
 * `{ method, url, headers, query, body }` request and returns a
 * `{ status, headers, body }` response. This adapter only translates
 * to/from Express's native `req`/`res`.
 */
import { toRawRequest } from '@exortek/shared/express-adapter';
import { sendExpressResponse } from '@exortek/shared/http';

import { errorResponse } from '../response.js';
import { peerCertificateOf } from './peer-certificate.js';
import { markOpenidConfigurationMounted, serverRoutes } from './routes.js';

export { endpointPaths } from './routes.js';

/**
 * Wrap a single server handler as an Express `(req, res)` handler.
 *
 * @param {(raw: import('../request.js').RawRequest) => import('../response.js').ServerResponse | Promise<import('../response.js').ServerResponse>} handler
 * @returns {(req: any, res: any) => Promise<void>}
 */
export function expressHandler(handler) {
  return async function oauth2ExpressHandler(req, res) {
    // An unexpected throw is masked as `server_error` at the boundary
    // rather than surfaced to Express's default handler (which would leak
    // a stack trace in development).
    let out;
    try {
      out = await handler({ ...toRawRequest(req), ...peerCertificateOf(req.socket ?? req.connection) });
    } catch (err) {
      out = errorResponse(err);
    }
    sendExpressResponse(res, out);
  };
}

/**
 * The per-endpoint Express handlers for an authorization server — mount
 * them on your own routes (symmetric with `oauthLogin` on the RP side):
 *
 *   const oauth2 = oauth2Handlers(server);
 *   app.get('/authorize', oauth2.authorize);
 *   app.post('/token', rateLimit, oauth2.token); // your own middleware, your own paths
 *
 * @param {ReturnType<import('../index.js').createServer>} server
 * @returns {{ metadata: Function, openidConfiguration: Function, authorize: Function, token: Function, revoke: Function, introspect: Function, par: Function, deviceAuthorization: Function, register: Function }}
 */
export function oauth2Handlers(server) {
  return {
    metadata: expressHandler(server.metadata),
    openidConfiguration: expressHandler(server.openidConfiguration),
    authorize: expressHandler(server.authorize),
    token: expressHandler(server.token),
    revoke: expressHandler(server.revoke),
    introspect: expressHandler(server.introspect),
    par: expressHandler(server.par),
    deviceAuthorization: expressHandler(server.deviceAuthorization),
    register: expressHandler(server.register),
  };
}

/**
 * Register every authorization-server endpoint on an Express app — the
 * one-call form of {@link oauth2Handlers}, mounting each at the path
 * portion of its configured URL (so a custom `endpoints` override stays
 * consistent with the advertised metadata and the DPoP `htu`). The
 * discovery document is served from both well-known paths.
 *
 * @param {import('@exortek/shared/types').ExpressAppLike} app                              an Express application / router
 * @param {ReturnType<import('../index.js').createServer>} server
 * @param {{ basePath?: string, openidConfiguration?: boolean }} [options]
 *   `openidConfiguration` forces (true) or suppresses (false) the
 *   `/.well-known/openid-configuration` route; by default an OpenID Provider
 *   serves it unless an `@exortek/oidc` provider built on this server owns it.
 */
export function mountOAuth2Server(app, server, options = {}) {
  const base = options.basePath ?? '';
  const h = oauth2Handlers(server);
  for (const { method, path, handler } of serverRoutes(server, options.openidConfiguration)) {
    app[method === 'GET' ? 'get' : 'post'](`${base}${path}`, h[handler]);
  }
  markOpenidConfigurationMounted(server, options.openidConfiguration);
}
