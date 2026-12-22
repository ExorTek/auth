import { isString, isUndefined } from '@exortek/shared/predicates';
import { createSweeper } from '@exortek/shared/sweeper';
import { invalidArgument } from '../internal/guards.js';

/**
 * @typedef {object} SessionRecord
 * @property {string} sid
 * @property {string | null} uid
 * @property {object} claims
 * @property {number} issuedAt
 * @property {number} expiresAt         Absolute TTL — after this the session is dead.
 * @property {number} lastSeenAt        Refreshed on `touch`; drives the idle-TTL check.
 * @property {number} [freshAt]         Last fresh-auth timestamp (sudo mode).
 * @property {boolean} [rememberMe]    Issued with `rememberMe` — rotate keeps its cookie persistent.
 * @property {string} [deviceLabel]
 * @property {string} [ip]
 * @property {string} [ua]
 * @property {string} [impersonatedBy]  Admin user ID if this is an impersonation.
 * @property {string} [impersonationReason]  Why the admin impersonated, when given.
 * @property {boolean} isAnonymous
 * @property {boolean} revoked          `true` once `revoke` has been called.
 * @property {string} [revokedReason]
 */

/**
 * @typedef {object} SessionStore
 * @property {(sid: string) => Promise<SessionRecord | null>} get
 * @property {(record: SessionRecord) => Promise<void>} put
 *   Insert-or-replace. Also updates the reverse `user → set(sid)` index.
 * @property {(sid: string, patch: Partial<SessionRecord>, current?: SessionRecord) => Promise<SessionRecord | null>} update
 *   Merge-patch a session. `current` is the record the caller just read
 *   with `get` — a store may use it to skip re-reading (the manager's
 *   rolling touch passes it). Returns the updated record, or `null` if the
 *   sid isn't present.
 * @property {(sid: string, reason?: string) => Promise<boolean>} revoke
 *   Mark a single session as revoked. Returns `true` if it was already
 *   in the store (whether previously revoked or not), `false` if not
 *   present.
 * @property {(sid: string, reason?: string) => Promise<boolean>} [consume]
 *   Optional atomic claim used by `rotate()`. Revoke `sid` and resolve
 *   `true` only for the one caller that performed the revocation; resolve
 *   `false` when the session is missing or already revoked. A store shared
 *   by several processes should implement it with a compare-and-set so two
 *   workers rotating one token cannot both succeed.
 * @property {(uid: string, reason?: string) => Promise<number>} revokeAllForUser
 *   Revoke every session belonging to `uid`. Returns the count revoked.
 * @property {(uid: string, keepSid: string, reason?: string) => Promise<number>} revokeAllExcept
 *   Revoke every session for `uid` other than `keepSid`. Returns the
 *   count revoked.
 * @property {(uid: string) => Promise<SessionRecord[]>} listByUser
 *   Return every non-revoked, non-expired session for `uid`, newest first.
 * @property {(uid: string, hint?: { limit?: number }) => Promise<number>} countActive
 *   Number of non-revoked, non-expired sessions for `uid`. Cheaper than
 *   materialising the array when you only need the count. With `hint.limit` a
 *   store may return any upper bound that is below the limit instead.
 * @property {() => void} [_stop]
 *   Optional cleanup — memory store starts a sweep timer that
 *   `_stop()` cancels. Called from tests; production doesn't need it.
 */

/**
 * @typedef {object} MemoryStoreOptions
 * @property {number} [maxSessions=100000]
 *   Absolute cap on session count. Protects against a leaky app slowly
 *   filling process memory. When hit, expired/revoked entries are swept
 *   first; if still full, the least-recently-seen ANONYMOUS session is
 *   evicted before any authenticated one — so an anonymous-session
 *   flood can't force-logout real users. With no anonymous session left,
 *   the user holding the most sessions loses their own least-recently-used
 *   one; the global LRU applies only when no user holds more than one.
 *   Among equally busy users, the one who reached that count first pays.
 *   With `anonymous: true`, still pair this store with an IP rate limit on
 *   session creation, and rate-limit logins: eviction does not stop an
 *   attacker who spreads sessions over many accounts.
 * @property {number} [maxSessionsPerUser=50]
 *   Cap on stored sessions per user. A user going over it loses their own
 *   least-recently-used session, so one account logging in over and over cannot fill
 *   the store and push other users' sessions out. Pair it with a login
 *   rate limit; `concurrentLimit` on the manager is the stricter,
 *   user-facing version of the same idea.
 * @property {number} [sweepMs=60000]
 *   How often the store scans for expired entries and drops them.
 *   Deferred cleanup is fine — expired records never verify, and
 *   `listByUser` filters them out — but a periodic sweep keeps the
 *   backing map from ballooning.
 */

/**
 * In-process session store. Single-worker deployments and integration
 * tests only. For anything that runs across more than one Node process,
 * use `@exortek/session/stores/redis`.
 *
 * @param {MemoryStoreOptions} [options]
 * @returns {SessionStore}
 */
export function memoryStore(options = {}) {
  const maxSessions = options.maxSessions ?? 100_000;
  const sweepMs = options.sweepMs ?? 60_000;
  const maxSessionsPerUser = options.maxSessionsPerUser ?? 50;
  if (!Number.isInteger(maxSessionsPerUser) || maxSessionsPerUser < 1) {
    throw invalidArgument(`memoryStore: maxSessionsPerUser must be a positive integer; got ${maxSessionsPerUser}`);
  }
  if (!Number.isInteger(maxSessions) || maxSessions < 1) {
    throw invalidArgument(`memoryStore: maxSessions must be a positive integer; got ${maxSessions}`);
  }
  if (!Number.isInteger(sweepMs) || sweepMs < 1000) {
    throw invalidArgument(`memoryStore: sweepMs must be an integer ≥ 1000 ms; got ${sweepMs}`);
  }

  /** @type {Map<string, SessionRecord>} */
  const map = new Map();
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
  let lastSweepAt = 0;

  const sweep = () => {
    const now = Date.now();
    lastSweepAt = now;
    for (const [sid, rec] of map) {
      if (rec.revoked || rec.expiresAt <= now) {
        removeIndex(rec);
        anonymous.delete(sid);
        map.delete(sid);
      }
    }
  };
  const sweeper = createSweeper(sweep, sweepMs);
  sweeper.start();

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

  function ensureRoom() {
    if (map.size < maxSessions) {
      return;
    }
    // Reclaim expired / revoked entries first — a live session must not
    // be evicted while garbage occupies slots. The sweep is O(n), so a
    // full store runs it at most once a second instead of on every insert.
    if (Date.now() - lastSweepAt >= 1000) {
      sweep();
      if (map.size < maxSessions) {
        return;
      }
    }
    // Prefer the oldest ANONYMOUS session: with `anonymous: true` an
    // attacker can mint unlimited cookie-less sessions, and pure-LRU
    // eviction would let that flood push real users' authenticated
    // sessions out (a mass forced-logout DoS). The anonymous LRU is kept
    // separately, so this is O(1) rather than a scan of every session.
    const oldestAnonymous = anonymous.values().next();
    if (!oldestAnonymous.done) {
      evict(oldestAnonymous.value);
      return;
    }
    // Next, make the busiest user pay: otherwise one account logging in
    // over and over pushes everyone else's sessions out. O(1) — first user
    // of the top bucket, first (LRU) sid of that user.
    if (busiestCount > 1) {
      // A count above zero always has a non-empty bucket, and each user in it a sid.
      const uid = /** @type {Set<string>} */ (byCount.get(busiestCount)).values().next().value;
      const sids = /** @type {Set<string>} */ (byUser.get(/** @type {string} */ (uid)));
      evict(/** @type {string} */ (sids.values().next().value));
      return;
    }
    // Nobody holds more than one session, so fall back to the global LRU.
    // The map is kept in least-recently-seen order (update() re-inserts
    // on touch), so its first key is the LRU session.
    const oldest = map.keys().next();
    if (!oldest.done) {
      evict(oldest.value);
    }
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

  /**
   * @param {SessionRecord} rec
   * @param {number} now
   */
  function isActive(rec, now) {
    return !rec.revoked && rec.expiresAt > now;
  }

  return {
    async get(sid) {
      const rec = map.get(sid);
      return rec ? structuredClone(rec) : null;
    },

    async put(record) {
      if (!record || !isString(record.sid)) {
        throw invalidArgument('memoryStore.put.record.sid must be a string');
      }
      const existing = map.get(record.sid);
      if (existing) {
        removeIndex(existing);
      } else {
        // A user over their own cap loses their least-recently-used session
        // first, so a login flood never grows past the cap.
        const own = record.uid == null ? undefined : byUser.get(record.uid);
        if (own && own.size >= maxSessionsPerUser) {
          evict(/** @type {string} */ (own.values().next().value));
        }
        ensureRoom();
      }
      // Copy in: a caller holding on to `record.claims` must not be able to
      // change a stored session behind the store's back (Redis can't
      // either, because it serialises).
      const stored = structuredClone(record);
      map.set(stored.sid, stored);
      addIndex(stored);
      trackAnonymous(stored, true);
    },

    async update(sid, patch) {
      const existing = map.get(sid);
      if (!existing) {
        return null;
      }
      const next = { ...existing, ...structuredClone(patch) };
      if (patch.uid !== undefined && patch.uid !== existing.uid) {
        removeIndex(existing);
        addIndex(next);
      }
      // Delete-then-set keeps Map iteration order = LRU order, which
      // makes ensureRoom's eviction scan O(1) in the common case.
      const touched = !isUndefined(patch.lastSeenAt);
      if (touched) {
        map.delete(sid);
        touchIndex(next);
      }
      map.set(sid, next);
      trackAnonymous(next, touched);
      return structuredClone(next);
    },

    async revoke(sid, reason) {
      const rec = map.get(sid);
      if (!rec) {
        return false;
      }
      rec.revoked = true;
      if (reason) {
        rec.revokedReason = reason;
      }
      map.set(sid, rec);
      return true;
    },

    async consume(sid, reason) {
      const rec = map.get(sid);
      if (!rec || rec.revoked) {
        return false;
      }
      rec.revoked = true;
      if (reason) {
        rec.revokedReason = reason;
      }
      return true;
    },

    async revokeAllForUser(uid, reason) {
      const set = byUser.get(uid);
      if (!set || set.size === 0) {
        return 0;
      }
      let count = 0;
      for (const sid of set) {
        const rec = map.get(sid);
        if (rec && !rec.revoked) {
          rec.revoked = true;
          if (reason) {
            rec.revokedReason = reason;
          }
          count++;
        }
      }
      return count;
    },

    async revokeAllExcept(uid, keepSid, reason) {
      const set = byUser.get(uid);
      if (!set || set.size === 0) {
        return 0;
      }
      let count = 0;
      for (const sid of set) {
        if (sid === keepSid) {
          continue;
        }
        const rec = map.get(sid);
        if (rec && !rec.revoked) {
          rec.revoked = true;
          if (reason) {
            rec.revokedReason = reason;
          }
          count++;
        }
      }
      return count;
    },

    async listByUser(uid) {
      const set = byUser.get(uid);
      if (!set) {
        return [];
      }
      const now = Date.now();
      const out = [];
      for (const sid of set) {
        const rec = map.get(sid);
        if (rec && isActive(rec, now)) {
          out.push(structuredClone(rec));
        }
      }
      out.sort((a, b) => b.lastSeenAt - a.lastSeenAt);
      return out;
    },

    async countActive(uid) {
      const set = byUser.get(uid);
      if (!set) {
        return 0;
      }
      const now = Date.now();
      let count = 0;
      for (const sid of set) {
        const rec = map.get(sid);
        if (rec && isActive(rec, now)) {
          count++;
        }
      }
      return count;
    },

    _stop: sweeper.stop,
  };
}
