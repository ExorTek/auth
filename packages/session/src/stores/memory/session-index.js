/**
 * Secondary indexes of the memory store: sessions per user, users per session
 * count and the anonymous LRU. Records themselves live in the caller's `map`.
 */

/**
 * @typedef {import('../memory.js').SessionRecord} SessionRecord
 */

/** @param {Map<string, SessionRecord>} map  sid → record, owned by the store. */
export function createSessionIndex(map) {
  /** @type {Map<string, Set<string>>} — user → set(sid), least-recently-seen first */
  const byUser = new Map();
  /**
   * Users bucketed by how many sessions they hold, so a full store finds the
   * busiest one without scanning. A count only ever moves by one, which keeps
   * `busiestCount` exact in O(1).
   *
   * @type {Map<number, Set<string>>} — session count → set(uid)
   */
  const byCount = new Map();
  let busiestCount = 0;
  /** @type {Set<string>} anonymous sids, least-recently-seen first */
  const anonymous = new Set();

  /** @param {string} sid */
  function evict(sid) {
    const victim = map.get(sid);
    if (victim) {
      removeIndex(victim);
    }
    anonymous.delete(sid);
    map.delete(sid);
  }

  /**
   * Keep the anonymous LRU in step with the main map.
   *
   * @param {SessionRecord} rec
   * @param {boolean} touched
   */
  function trackAnonymous(rec, touched) {
    if (!rec.isAnonymous) {
      anonymous.delete(rec.sid);
      return;
    }
    if (touched) {
      anonymous.delete(rec.sid);
    }
    anonymous.add(rec.sid);
  }

  /**
   * Move `uid` between count buckets; `from` and `to` differ by one.
   *
   * @param {string} uid
   * @param {number} from
   * @param {number} to
   */
  function recount(uid, from, to) {
    const previous = byCount.get(from);
    if (previous) {
      previous.delete(uid);
      if (previous.size === 0) {
        byCount.delete(from);
      }
    }
    if (to > 0) {
      let bucket = byCount.get(to);
      if (!bucket) {
        bucket = new Set();
        byCount.set(to, bucket);
      }
      bucket.add(uid);
    }
    if (to > busiestCount || (from === busiestCount && !byCount.has(from))) {
      busiestCount = to;
    }
  }

  /** @param {SessionRecord} rec */
  function addIndex(rec) {
    if (rec.uid == null) {
      return;
    }
    let set = byUser.get(rec.uid);
    if (!set) {
      set = new Set();
      byUser.set(rec.uid, set);
    }
    set.add(rec.sid);
    recount(rec.uid, set.size - 1, set.size);
  }

  /** @param {SessionRecord} rec */
  function removeIndex(rec) {
    if (rec.uid == null) {
      return;
    }
    const set = byUser.get(rec.uid);
    if (!set || !set.delete(rec.sid)) {
      return;
    }
    recount(rec.uid, set.size + 1, set.size);
    if (set.size === 0) {
      byUser.delete(rec.uid);
    }
  }

  /**
   * Make `rec` its user's most-recently-seen session.
   *
   * @param {SessionRecord} rec
   */
  function touchIndex(rec) {
    const set = byUser.get(/** @type {string} */ (rec.uid));
    if (set?.delete(rec.sid)) {
      set.add(rec.sid);
    }
  }

  /** @returns {string | undefined} The least-recently-seen anonymous sid. */
  function oldestAnonymous() {
    return anonymous.values().next().value;
  }

  /**
   * The least-recently-seen sid of the user holding the most sessions, or
   * `undefined` when nobody holds more than one. O(1) — first user of the top
   * bucket, first (LRU) sid of that user.
   *
   * @returns {string | undefined}
   */
  function busiestUserOldest() {
    if (busiestCount <= 1) {
      return undefined;
    }
    // A count above zero always has a non-empty bucket, and each user in it a sid.
    const uid = /** @type {Set<string>} */ (byCount.get(busiestCount)).values().next().value;
    const sids = /** @type {Set<string>} */ (byUser.get(/** @type {string} */ (uid)));
    return sids.values().next().value;
  }

  return { byUser, evict, trackAnonymous, addIndex, removeIndex, touchIndex, oldestAnonymous, busiestUserOldest };
}
