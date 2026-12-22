/**
 * Bounded in-memory map — the one capacity policy for every memory store.
 *
 * When a new key arrives and the map is full:
 *   1. expired entries are reclaimed first (at most once a second);
 *   2. if still full, the oldest entry that is NOT protected is evicted;
 *   3. if every entry is protected, only the new key is refused with a
 *      `StoreFullError`. The store itself keeps working for existing keys.
 *
 * An entry is protected when dropping it would weaken a guarantee: a
 * single-use marker (replay window), an over-limit counter or an active
 * ban. By default every entry is protected, so nothing is ever evicted.
 *
 * Memory stores built on this are single-process and dev-grade; point
 * production deployments at a shared store such as Redis.
 */

import { BaseError } from './errors.js';
import { isFunction, isInteger } from './predicates.js';

export const STORE_FULL = 'STORE_FULL';

/**
 * Raised for a new key when the store is full of protected entries.
 * Branch on `err.code === 'STORE_FULL'`, not `instanceof`: this module is
 * inlined into every package's bundle, so class identity differs per copy.
 */
export class StoreFullError extends BaseError {
  static statuses = { [STORE_FULL]: 503 };
}

/**
 * @param {unknown} err
 * @returns {boolean}
 */
export function isStoreFull(err) {
  return err instanceof Error && /** @type {{ code?: unknown }} */ (err).code === STORE_FULL;
}

/**
 * Background sweep that never keeps the process alive. The caller validates
 * `sweepMs`.
 *
 * @param {() => unknown} fn
 * @param {number} sweepMs
 * @returns {{ stop: () => void }}
 */
export function createSweeper(fn, sweepMs) {
  const timer = setInterval(fn, sweepMs);
  if (isFunction(timer.unref)) {
    timer.unref();
  }
  return { stop: () => clearInterval(timer) };
}

/**
 * @template V
 * @typedef {object} BoundedMapOptions
 * @property {number} [maxKeys=10000]  Hard cap on entries.
 * @property {(entry: V, now: number) => boolean} isExpired  True when the entry may be dropped for free.
 * @property {(entry: V, now: number) => boolean} [isProtected]  True when the entry must never be evicted. Default: all entries.
 * @property {string} [name='store']  Used in the error message.
 */

/**
 * @template V
 * @param {BoundedMapOptions<V>} options
 * @param {import('./asserts.js').WrapFn} [wrap]  Error factory for option validation.
 */
export function createBoundedMap(options, wrap) {
  const fail = wrap ?? (msg => new TypeError(msg));
  const maxKeys = options.maxKeys ?? 10_000;
  const name = options.name ?? 'store';
  const { isExpired } = options;
  const isProtected = options.isProtected ?? (() => true);

  if (!isInteger(maxKeys) || maxKeys < 1) {
    throw fail(`${name}.maxKeys must be a positive integer; got ${maxKeys}`);
  }
  if (!isFunction(isExpired)) {
    throw fail(`${name}.isExpired must be a function`);
  }
  if (!isFunction(isProtected)) {
    throw fail(`${name}.isProtected must be a function`);
  }

  /** @type {Map<string, V>} */
  const map = new Map();
  let lastFullSweep = 0;

  function sweep() {
    const now = Date.now();
    for (const [key, entry] of map) {
      if (isExpired(entry, now)) {
        map.delete(key);
      }
    }
  }

  function evictOne() {
    const now = Date.now();
    for (const [key, entry] of map) {
      if (!isProtected(entry, now)) {
        map.delete(key);
        return true;
      }
    }
    return false;
  }

  function ensureRoom() {
    if (map.size < maxKeys) {
      return;
    }
    const now = Date.now();
    if (now - lastFullSweep >= 1000) {
      lastFullSweep = now;
      sweep();
    }
    if (map.size >= maxKeys && !evictOne()) {
      throw new StoreFullError(
        STORE_FULL,
        `${name}: all ${maxKeys} keys are live and protected — refusing the new key (raise maxKeys or use a shared store)`,
        { details: { maxKeys } },
      );
    }
  }

  return {
    /**
     * @param {string} key
     * @returns {V | undefined}  The live entry; an expired one is dropped.
     */
    get(key) {
      const entry = map.get(key);
      if (entry === undefined) {
        return undefined;
      }
      if (isExpired(entry, Date.now())) {
        map.delete(key);
        return undefined;
      }
      return entry;
    },

    /**
     * @param {string} key
     * @param {V} entry
     * @throws {StoreFullError} for a new key when no room can be made
     */
    set(key, entry) {
      if (!map.has(key)) {
        ensureRoom();
      }
      map.set(key, entry);
    },

    /** @param {string} key */
    delete(key) {
      return map.delete(key);
    },

    sweep,
    clear: () => map.clear(),
    get size() {
      return map.size;
    },
  };
}
