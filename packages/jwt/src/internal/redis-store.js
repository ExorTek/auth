/**
 * Redis-backed blacklist / refresh-token store.
 *
 * A thin binding over `@exortek/shared/registry-store` — the ioredis /
 * node-redis dialect handling, native `PX` TTL, the per-family index that
 * `deleteAll({ familyId })` reads, and the atomic rotation Lua all live there. This file supplies jwt's error
 * class and default key prefix, and declares the public store types locally
 * so the emitted `.d.ts` stays self-contained.
 */

import { createRedisRegistryStore } from '@exortek/shared/registry-store';

import { JwtError, ErrorCode } from './errors.js';

/**
 * @typedef {import('./memory-store.js').Store} Store
 *
 * @typedef {Object} RedisConfig
 * @property {import('@exortek/shared/types').RedisLike} client        ioredis or redis@4 client
 * @property {string} [keyPrefix]
 * @property {'ioredis' | 'node-redis'} [dialect]
 *   Override auto-detection for wrapped/proxied clients whose
 *   `constructor.name` doesn't match the underlying driver.
 * @property {boolean} [scanLegacyFamilies]
 *   Let `deleteAll({ familyId })` scan the whole key prefix when the family
 *   has no index, to reach refresh records written by version 2.0.0 or
 *   earlier. Off by default: such records stay refused by the family
 *   tombstone and expire on their own.
 */

/**
 * @param {RedisConfig} options
 * @returns {Store}
 */
export function createRedisStore(options) {
  return createRedisRegistryStore(
    { StoreError: JwtError, storeErrorCode: ErrorCode.STORE_ERROR, defaultKeyPrefix: 'jwt:bl:' },
    options,
  );
}
