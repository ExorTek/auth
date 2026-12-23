/**
 * In-process refresh-token registry with configurable GC.
 *
 * A thin binding over `@exortek/shared/registry-store` — the Map-backed
 * implementation, expiry-on-read, and the `interval` / `lazy` / `lru` GC
 * strategies all live there. This file supplies paseto's error class and
 * its duration parser, and declares the public store types locally so the
 * emitted `.d.ts` stays self-contained (no reference to the private,
 * never-published `@exortek/shared`).
 *
 *   - `interval` (default) — periodic sweep of expired entries.
 *   - `lazy` — no sweep; expired entries linger until queried.
 *   - `lru` — `interval` plus a `maxSize` cap; at the cap the oldest
 *     refresh record that was never rotated is evicted. Blacklist entries,
 *     tombstones and used records are kept until they expire; if only those
 *     remain, `add` throws `STORE_ERROR`.
 */

import { createMemoryRegistryStore } from '@exortek/shared/registry-store';

import { PasetoError, ErrorCode } from './errors.js';
import { parseDurationSeconds } from './duration.js';

/**
 * @typedef {Object} StoreRecord
 * @property {number} expiresAt
 * @property {Record<string, unknown>} [metadata]
 *
 * @typedef {Object} MarkUsedResult
 * @property {boolean} swapped
 * @property {StoreRecord} record
 *
 * @typedef {Object} RotateChild
 * @property {string} key                        store key of the successor record
 * @property {number} expiresAt                  NumericDate
 * @property {Record<string, unknown>} metadata
 *
 * @typedef {Object} RotateGuard
 * @property {string} [revokedKey]   key of the family's revocation record; when present it blocks the rotation
 * @property {number} [startedAt]    ms epoch the lineage started; a revocation recorded before it does not block
 * @property {string} [successor]    base64url value kept on the parent for grace-window replays
 *
 * @typedef {Object} RotateResult
 * @property {'rotated' | 'used' | 'revoked'} outcome
 *   `rotated`: the parent is stamped used and the successor is stored.
 *   `used`: the parent was already used. `revoked`: the family is revoked.
 *   Nothing changes unless the outcome is `rotated`.
 * @property {StoreRecord} record    the parent record after the operation
 *
 * @typedef {Object} Store
 * @property {(key: string, expiresAt: number, metadata?: Record<string, unknown>) => Promise<void>} add
 * @property {(key: string) => Promise<boolean>} has
 * @property {(key: string) => Promise<StoreRecord | null>} get
 * @property {(key: string) => Promise<void>} delete
 * @property {(filter: Record<string, unknown>) => Promise<number>} deleteAll
 * @property {(key: string, nowSec: number) => Promise<MarkUsedResult | null>} [markUsed]
 * @property {(key: string, nowSec: number, child: RotateChild, guard?: RotateGuard) => Promise<RotateResult | null>} [rotate]
 *   Atomic refresh rotation: stamp `key` used and store `child` in one step.
 *   Without it, rotation falls back to `markUsed` (or `get` + `add`).
 * @property {() => number} size
 * @property {() => void} _stop
 *
 * @typedef {Object} MemoryConfig
 * @property {number} [maxSize]
 * @property {{ strategy?: 'interval' | 'lazy' | 'lru', interval?: string | number, maxSize?: number }} [gc]
 */

/**
 * @param {MemoryConfig} [options]
 * @returns {Store}
 */
export function createMemoryStore(options) {
  return createMemoryRegistryStore(
    { StoreError: PasetoError, storeErrorCode: ErrorCode.STORE_ERROR, parseIntervalSeconds: parseDurationSeconds },
    options,
  );
}
