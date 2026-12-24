/**
 * Bounded in-memory map — the one capacity policy for every memory store.
 *
 * When a new key arrives and the map is full:
 *   1. expired entries are reclaimed first (at most once a second);
 *   2. if still full, the oldest entry that is NOT protected is evicted —
 *      or, when the map has a `score`, the lowest-scored of the oldest
 *      {@link EVICTION_SCAN} unprotected entries (ties go to the oldest);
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
import { defaultWrap } from './asserts.js';

export const STORE_FULL = 'STORE_FULL';

/** How many of the oldest unprotected entries a scored eviction compares. */
const EVICTION_SCAN = 32;

/** Maximum number of entries examined per incremental {@link sweep} call. */
const SWEEP_BATCH = 256;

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
 * @template V
 * @typedef {object} BoundedMapOptions
 * @property {number} [maxKeys=10000]  Hard cap on entries.
 * @property {(entry: V, now: number) => boolean} isExpired  True when the entry may be dropped for free.
 * @property {(entry: V, now: number) => boolean} [isProtected]  True when the entry must never be evicted. Default: all entries.
 *   A full scan that finds nothing to evict is remembered until an entry is set, removed or swept, so the
 *   answer may only turn false through `set` or with time (a sweep runs at least once a second while full);
 *   changing an entry in place may only make it protected.
 * @property {(entry: V) => number} [score]  Eviction weight: the lowest-scored of the oldest
 *   unprotected entries goes first, so an entry worth more (a counter close to its limit)
 *   outlives filler written after it. Without it the oldest unprotected entry goes.
 * @property {(key: string, entry: V) => void} [onRemove]  Called for every entry that leaves through `delete`,
 *   expiry, a sweep or eviction, so a caller can keep a secondary index. Not called by `clear` or an overwrite.
 * @property {string} [name='store']  Used in the error message.
 * @property {string} [capacityOption='maxKeys']  The caller's name for `maxKeys`, so the error messages
 *   point at the option the user actually passes (e.g. `maxEntries`).
 */

/**
 * @template V
 * @param {BoundedMapOptions<V>} options
 * @param {import('./asserts.js').WrapFn} [wrap]  Error factory for option validation.
 */
export function createBoundedMap(options, wrap) {
  const fail = wrap ?? defaultWrap;
  const maxKeys = options.maxKeys ?? 10_000;
  const name = options.name ?? 'store';
  const capacityOption = options.capacityOption ?? 'maxKeys';
  const { isExpired, onRemove, score } = options;
  const isProtected = options.isProtected ?? (() => true);

  if (!isInteger(maxKeys) || maxKeys < 1) {
    throw fail(`${name}.${capacityOption} must be a positive integer; got ${maxKeys}`);
  }
  if (!isFunction(isExpired)) {
    throw fail(`${name}.isExpired must be a function`);
  }
  if (!isFunction(isProtected)) {
    throw fail(`${name}.isProtected must be a function`);
  }
  if (score !== undefined && !isFunction(score)) {
    throw fail(`${name}.score must be a function`);
  }

  /** @type {Map<string, V>} */
  const map = new Map();
  let lastSweep = 0;
  /** @type {MapIterator<[string, V]> | null} */
  let sweepCursor = null;
  // Set when a scan found every entry protected, so a flood of new keys
  // against a full store is refused without rescanning each time. Cleared
  // by anything that can make an entry evictable: a set, a removal or a
  // sweep (time can lapse a protection, and ensureRoom sweeps once a second).
  let nothingEvictable = false;

  /**
   * @param {string} key
   * @param {V} entry
   */
  function remove(key, entry) {
    nothingEvictable = false;
    map.delete(key);
    onRemove?.(key, entry);
  }

  function sweep() {
    nothingEvictable = false;
    if (map.size === 0) {
      sweepCursor = null;
      return;
    }
    const now = Date.now();
    let examined = 0;
    while (examined < SWEEP_BATCH) {
      if (sweepCursor === null) {
        sweepCursor = map.entries();
      }
      const next = sweepCursor.next();
      if (next.done) {
        sweepCursor = null;
        if (examined === 0 && map.size > 0) {
          continue;
        }
        break;
      }
      examined += 1;
      const [key, entry] = next.value;
      if (isExpired(entry, now)) {
        remove(key, entry);
      }
    }
  }

  function evictOne() {
    if (nothingEvictable) {
      return false;
    }
    const now = Date.now();
    /** @type {[string, V] | undefined} */
    let victim;
    let victimScore = Infinity;
    let scanned = 0;
    for (const [key, entry] of map) {
      if (isProtected(entry, now)) {
        continue;
      }
      if (!score) {
        victim = [key, entry];
        break;
      }
      const value = score(entry);
      if (victim === undefined || value < victimScore) {
        victim = [key, entry];
        victimScore = value;
      }
      if (++scanned >= EVICTION_SCAN) {
        break;
      }
    }
    if (victim === undefined) {
      nothingEvictable = true;
      return false;
    }
    remove(victim[0], victim[1]);
    return true;
  }

  function ensureRoom() {
    if (map.size < maxKeys) {
      return;
    }
    const now = Date.now();
    if (now - lastSweep >= 1000) {
      lastSweep = now;
      sweep();
    }
    if (map.size >= maxKeys && !evictOne()) {
      throw new StoreFullError(
        STORE_FULL,
        `${name}: all ${maxKeys} keys are live and protected — refusing the new key (raise ${capacityOption} or use a shared store)`,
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
        remove(key, entry);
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
      nothingEvictable = false;
    },

    /** @param {string} key */
    delete(key) {
      const entry = map.get(key);
      if (entry === undefined) {
        return false;
      }
      remove(key, entry);
      return true;
    },

    /** Every entry in insertion order, expired ones included until reclaimed. */
    [Symbol.iterator]: () => map.entries(),

    sweep,
    clear: () => {
      nothingEvictable = false;
      sweepCursor = null;
      map.clear();
    },
    get size() {
      return map.size;
    },
  };
}
