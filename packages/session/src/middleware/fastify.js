import { appendSetCookieFastify } from '@exortek/shared/http';
import { definePlugin } from '@exortek/shared/fastify-adapter';

import { bindCookieHelpers, bindRequestManager, resolveManager } from './core.js';

/**
 * Fastify plugin factory. Registers a preHandler hook so that:
 *
 *   1. `request.session` is populated on every request (or `null` if
 *      unauthenticated).
 *   2. `reply.setSessionCookie(token)` and `reply.clearSessionCookie()`
 *      convenience methods are added to the reply, wiring the
 *      `Set-Cookie` header automatically.
 *   3. `request.sessions` exposes the manager for handlers that need
 *      the full API (rotate, requireFreshAuth, impersonate, …).
 *
 * @param {import('../manager.js').SessionManagerConfig | ReturnType<typeof import('../manager.js').createSessionManager>} configOrManager
 */
export function sessionPlugin(configOrManager) {
  const sessions = resolveManager(configOrManager);

  const plugin = definePlugin(
    async function sessionPluginFn(/** @type {any} */ fastify) {
      fastify.decorateRequest('session', null);
      fastify.decorateRequest('sessions', null);
      fastify.decorateReply('setSessionCookie', null);
      fastify.decorateReply('clearSessionCookie', null);

      fastify.addHook('preHandler', async (/** @type {any} */ request, /** @type {any} */ reply) => {
        request.sessions = bindRequestManager(sessions, request);
        request.session = await sessions.verify(request);
        const helpers = bindCookieHelpers(
          {
            // Fastify appends `set-cookie` itself, so nothing is read back:
            // a merged array would repeat the cookies already on the reply.
            getHeader: () => undefined,
            setHeader: (/** @type {string} */ value) => appendSetCookieFastify(reply, value),
          },
          sessions,
          request,
        );
        reply.setSessionCookie = helpers.setSessionCookie;
        // Returns the revoke promise so callers can `await reply.clearSessionCookie()`
        // and see a store failure.
        reply.clearSessionCookie = helpers.clearSessionCookie;
      });
    },
    '@exortek/session',
    { fastify: null },
  );

  return {
    manager: sessions,
    plugin,
  };
}

export default sessionPlugin;
