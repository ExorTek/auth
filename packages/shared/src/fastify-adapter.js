/**
 * Fastify side of the adapter kit: request shaping and plugin metadata.
 * Response writers and `Set-Cookie` live in `./http.js`.
 */

import { fastifyPlugin } from './fastify-plugin.js';

/** The Fastify range every adapter declares unless it opts out. */
const FASTIFY_RANGE = '^4.28.0 || ^5.0.0';

/**
 * {@link import('./express-adapter.js').toRawRequest} for a Fastify request.
 * `url` is the routed one (after `rewriteUrl`), not `originalUrl`.
 *
 * @param {any} request
 * @returns {import('./http.js').RawHttpRequest}
 */
export function toRawRequest(request) {
  return {
    method: request.method,
    url: request.url,
    headers: request.headers,
    ip: request.ip,
    query: request.query,
    body: request.body,
  };
}

/**
 * Stamp a plugin with its metadata through {@link fastifyPlugin}.
 *
 * @param {any} fn      Plugin function `(fastify, options) => …`
 * @param {string} name Plugin name Fastify reports and matches dependencies on
 * @param {Omit<import('./fastify-plugin.js').PluginOptions, 'name' | 'fastify'> & { fastify?: string | null }} [options]
 *   `fastify` defaults to `'^4.28.0 || ^5.0.0'`, the range of the manifests' Fastify peer; `null` declares no version range.
 * @returns {Function}
 */
export function definePlugin(fn, name, options = {}) {
  const { fastify = FASTIFY_RANGE, ...rest } = options;
  return fastifyPlugin(fn, fastify === null ? { ...rest, name } : { ...rest, name, fastify });
}
