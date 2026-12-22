import { isFunction } from '@exortek/shared/predicates';
import { fastifyPlugin } from '@exortek/shared/fastify-plugin';

import { bindCookieHelpers, resolveManager } from './core.js';

/**
 * Fastify plugin factory. Registers preHandler + onSend hooks so that:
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

  const plugin = fastifyPlugin(
    async function sessionPluginFn(fastify) {
      fastify.decorateRequest('session', null);
      fastify.decorateRequest('sessions', null);
      fastify.decorateReply('setSessionCookie', null);
      fastify.decorateReply('clearSessionCookie', null);

      fastify.addHook('preHandler', async (request, reply) => {
        request.sessions = sessions;
        request.session = await sessions.verify(request);
        const helpers = bindCookieHelpers(
          {
            getHeader: () => (isFunction(reply.getHeader) ? reply.getHeader('set-cookie') : undefined),
            // `reply.header('Set-Cookie', v)` REPLACES the current value on
            // Fastify — there's no implicit append, hence the read above.
            setHeader: value => reply.header('Set-Cookie', value),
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
    { name: '@exortek/session' },
  );

  return {
    manager: sessions,
    plugin,
  };
}

export default sessionPlugin;
