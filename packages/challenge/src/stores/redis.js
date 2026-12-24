/**
 * Redis-backed store for challenge single-use enforcement.
 *
 * Cluster-safe: state lives in Redis, so a challenge accepted on one
 * worker cannot be replayed on another. Takes an `ioredis` or
 * `node-redis` v4+ client: the two drivers whose `eval` calling convention
 * the store speaks.
 *
 * Atomicity: `incr` runs a single Lua script that INCR's the key and
 * PEXPIRE's it only when the key is fresh (count === 1). The TTL
 * anchors to the first increment — exactly what single-use enforcement
 * needs (the tombstone lives as long as the token could still verify,
 * then rolls off).
 */

import { createRedisIncrStore } from '@exortek/shared/incr-store';

import { ChallengeError, ErrorCode } from '../errors.js';
import { assertKnownOptions, invalidArgument } from '../internal/guards.js';

/** @type {import('@exortek/shared/asserts').WrapFn} */
const storeError = (message, extra) => new ChallengeError(ErrorCode.STORE_ERROR, message, extra);

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='chall:']   Prepended to every key.
 */

/**
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {RedisStoreOptions} [options]
 * @returns {import('./index.js').IncrStore}
 */
export function redisStore(client, options = {}) {
  assertKnownOptions(options, 'redisStore.options', ['keyPrefix']);
  return createRedisIncrStore(client, { keyPrefix: options.keyPrefix ?? 'chall:', wrapRuntime: storeError }, msg =>
    invalidArgument(`redisStore.client: ${msg}`),
  );
}
