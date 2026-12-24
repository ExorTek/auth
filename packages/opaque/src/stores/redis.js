/**
 * Redis-backed store for opaque tokens.
 *
 * Layout: `<keyPrefix><hash>` — a JSON blob of the caller's metadata,
 * with Redis's native `PX` TTL doing expiry (no application-level
 * sweep needed, unlike {@link memoryStore}). Cluster-safe: a token
 * created on one worker is immediately visible to every other.
 *
 * Takes an `ioredis` or `node-redis@4+` client; any other client is
 * refused.
 *
 * A failed command rejects with `OpaqueError` `STORE_ERROR` (driver error
 * on `cause`).
 */

import { assertRedisClient } from '@exortek/shared/redis-guard';
import { createRedisHelpers } from '@exortek/shared/redis-helpers';
import { parseDuration } from '@exortek/shared/duration';
import { runStoreOp } from '@exortek/shared/store-error';
import { ErrorCode, OpaqueError } from '../errors.js';
import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const storeError = (message, extra) => new OpaqueError(ErrorCode.STORE_ERROR, message, extra);

// Every command goes through this, so no driver error leaves the store raw.
const guard = (/** @type {string} */ label, /** @type {() => Promise<any>} */ operation) =>
  runStoreOp(label, storeError, operation);

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='opaque:']
 */

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {RedisStoreOptions} [options]
 * @returns {import('../index.js').OpaqueStore}
 */
export function redisStore(client, options = {}) {
  assertKnownOptions(options, 'redisStore.options', ['keyPrefix']);
  assertRedisClient(client, ['get', 'set', 'del'], invalidArgument);
  const keyPrefix = options.keyPrefix ?? 'opaque:';
  const helpers = createRedisHelpers(client, undefined, invalidArgument);
  const rk = (/** @type {string} */ key) => `${keyPrefix}${key}`;

  return {
    async set(key, value, opts = {}) {
      const json = JSON.stringify(value ?? {});
      if (opts.expiresIn !== undefined) {
        const ttlMs = parseDuration(opts.expiresIn);
        await guard('redisStore.set: SET', () => helpers.setWithTTL(rk(key), json, ttlMs));
      } else {
        await guard('redisStore.set: SET', () => helpers.setPlain(rk(key), json));
      }
    },

    async get(key) {
      return helpers.parseRecord(await guard('redisStore.get: GET', () => client.get(rk(key))));
    },

    async delete(key) {
      const removed = await guard('redisStore.delete: DEL', () => client.del(rk(key)));
      return removed > 0;
    },
  };
}
