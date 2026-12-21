/**
 * A single-use `jti` replay cache with O(1) amortised eviction. Both the
 * DPoP proof cache (RFC 9449) and the client-assertion cache (RFC 7523)
 * need the same thing: remember an id for a short window, reject a repeat,
 * and never grow without bound.
 *
 * A naive one-map cache with a "sweep the whole map when it gets big"
 * policy is O(n) on every call past the threshold. Instead we keep two
 * buckets and rotate: writes land in the live bucket; a lookup checks
 * both; once a full retention window passes the stale bucket is dropped
 * whole (every id in it has necessarily expired) and a fresh one takes
 * its place. Eviction is a single map swap, not a scan.
 *
 * Module-level and single-process by design — a multi-node deployment
 * that needs cross-node replay defence supplies a shared store instead.
 */

import { StoreFullError, STORE_FULL } from '@exortek/shared/bounded-map';

/**
 * @param {number} retentionMs   how long an id stays remembered
 * @param {number} [maxEntries=100000]  cap on remembered ids; a new id is refused (never an old one forgotten) when full
 * @returns {{ seen: (id: string) => boolean, size: () => number, clear: () => void }}
 */
export function createReplayCache(retentionMs, maxEntries = 100_000) {
  /** @type {Map<string, true>} */
  let live = new Map();
  /** @type {Map<string, true>} */
  let prev = new Map();
  let rotatedAt = Date.now();

  function rotateIfDue() {
    const elapsed = Date.now() - rotatedAt;
    if (elapsed < retentionMs) {
      return;
    }
    // `prev` is older than a full window → expired; drop it and promote
    // `live`. But after a long idle `live` itself is already older than a
    // window, so once two windows have elapsed BOTH buckets are stale and
    // promoting `live` would keep expired ids around another window — clear
    // both instead.
    prev = elapsed >= 2 * retentionMs ? new Map() : live;
    live = new Map();
    rotatedAt = Date.now();
  }

  return {
    /**
     * Record an id; return true if it was already present (a replay).
     *
     * @param {string} id
     * @returns {boolean}
     */
    seen(id) {
      rotateIfDue();
      if (live.has(id) || prev.has(id)) {
        return true;
      }
      // Forgetting a live id would reopen its replay window, so a full
      // cache refuses the new id instead.
      if (live.size + prev.size >= maxEntries) {
        throw new StoreFullError(STORE_FULL, `replay cache is full (${maxEntries} ids)`, { details: { maxEntries } });
      }
      live.set(id, true);
      return false;
    },
    size() {
      return live.size + prev.size;
    },
    clear() {
      live = new Map();
      prev = new Map();
      rotatedAt = Date.now();
    },
  };
}
