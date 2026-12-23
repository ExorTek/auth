/**
 * Duck-type guard for a Redis client (ioredis or node-redis). Every `@exortek/*`
 * package that ships a Redis store (jwt blacklist, session store,
 * security rate-limit) does the same "not null + required methods
 * are functions" check up front so a missing dependency surfaces as
 * a clean typed error instead of `TypeError: client.get is not a
 * function` deep in a store operation.
 *
 * Callers pass their own `wrap` callback that returns their typed
 * error class with the message (the `asserts.js` contract: it builds,
 * never throws) — this file throws it and has no opinion on the error
 * surface.
 */

/**
 * @param {unknown} client
 * @param {readonly string[]} methods  Method names that must be functions on the client.
 * @param {import('./asserts.js').WrapFn} wrap
 *   Builds the caller's typed error from a diagnostic message when the
 *   check fails.
 * @returns {void}
 */
export function assertRedisClient(client, methods, wrap) {
  if (!client || typeof client !== 'object') {
    throw wrap('client is required — pass a Redis-compatible instance (ioredis or node-redis)');
  }
  const c = /** @type {Record<string, unknown>} */ (client);
  for (const method of methods) {
    if (typeof c[method] !== 'function') {
      throw wrap(`client is missing '${method}()' — is this an ioredis or node-redis client?`);
    }
  }
}

/**
 * Like {@link assertRedisClient} for commands the two drivers spell
 * differently: each entry lists the accepted names of one command
 * (`['sadd', 'sAdd']`), and the client must have at least one of them.
 *
 * @param {unknown} client  Already checked by {@link assertRedisClient}.
 * @param {readonly (readonly string[])[]} commands
 * @param {import('./asserts.js').WrapFn} wrap
 * @returns {void}
 */
export function assertRedisCommands(client, commands, wrap) {
  const c = /** @type {Record<string, unknown>} */ (client);
  for (const names of commands) {
    if (!names.some(name => typeof c[name] === 'function')) {
      throw wrap(`client is missing '${names[0]}()' — is this an ioredis or node-redis client?`);
    }
  }
}
