import { isString, isUndefined } from '@exortek/shared/predicates';
import { createSweeper } from '@exortek/shared/sweeper';
import { invalidArgument } from '../internal/guards.js';
import { markRevoked } from '../internal/revoke.js';
import { createEviction } from './memory/eviction.js';
import { createSessionIndex } from './memory/session-index.js';

/**
 * @typedef {object} UserCutoff
 * @property {number} at              ms epoch of the revocation
 * @property {string | null} keep     sid whose lineage the revocation kept, if any
 */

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
 * @property {number} [authAt]           When the login behind this session happened (ms); rotations keep it.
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
 * @property {(uid: string, cutoff: UserCutoff, ttlMs: number) => Promise<void>} [setUserCutoff]
 *   Record that every session of `uid` from a login at or before
 *   `cutoff.at` is revoked (except the lineage of `cutoff.keep`). rotate()
 *   reads it to revoke a successor stored after the revocation listed the
 *   user's sessions.
 * @property {(uid: string) => Promise<UserCutoff | null>} [getUserCutoff]
 *   Number of non-revoked, non-expired sessions for `uid`. Cheaper than
 *   materialising the array when you only need the count. With `hint.limit` a
 *   store may return an upper bound instead (the size of an index that may
 *   still list revoked sessions); the manager reads `listByUser` when the
 *   answer reaches the limit.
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
 * A copy of a stored record that shares nothing with it. Most fields are
 * primitives; only object values (the claims) need a deep clone, which is
 * much cheaper than cloning the whole record on every read.
 *
 * @param {SessionRecord} rec
 * @returns {SessionRecord}
 */
function copyRecord(rec) {
  /** @type {Record<string, unknown>} */
  const out = {};
  for (const key of Object.keys(rec)) {
    const value = /** @type {Record<string, unknown>} */ (rec)[key];
    out[key] = value !== null && typeof value === 'object' ? structuredClone(value) : value;
  }
  return /** @type {SessionRecord} */ (out);
}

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
  const index = createSessionIndex(map);
  const { byUser, evict, trackAnonymous, addIndex, removeIndex, touchIndex } = index;
  const { sweep, ensureRoom } = createEviction(map, index, maxSessions);
  const sweeper = createSweeper(sweep, sweepMs);
  sweeper.start();

  /** @type {Map<string, UserCutoff & { until: number }>} */
  const cutoffs = new Map();
  const dropExpiredCutoffs = (/** @type {number} */ now) => {
    for (const [uid, entry] of cutoffs) {
      if (entry.until <= now) {
        cutoffs.delete(uid);
      }
    }
  };

  /**
   * @param {SessionRecord} rec
   * @param {number} now
   */
  function isActive(rec, now) {
    return !rec.revoked && rec.expiresAt > now;
  }

  /**
   * Mark a record revoked and take it out of its user's index. The record
   * itself stays (so `get` still reports it revoked) until the sweep; out of
   * the index it no longer counts toward `maxSessionsPerUser`, so the cap
   * never evicts a live session to make room next to a dead one.
   *
   * @param {SessionRecord} rec
   * @param {string} [reason]
   */
  function revokeRecord(rec, reason) {
    markRevoked(rec, reason);
    removeIndex(rec);
  }

  /**
   * Revoke the user's live sessions, all but `keepSid` when one is given.
   *
   * @param {string} uid
   * @param {string} [reason]
   * @param {string} [keepSid]
   * @returns {number} How many this call revoked.
   */
  function revokeUserSessions(uid, reason, keepSid) {
    let count = 0;
    for (const sid of byUser.get(uid) ?? []) {
      if (sid === keepSid) {
        continue;
      }
      const rec = map.get(sid);
      if (rec && !rec.revoked) {
        revokeRecord(rec, reason);
        count++;
      }
    }
    return count;
  }

  return {
    async get(sid) {
      const rec = map.get(sid);
      return rec ? copyRecord(rec) : null;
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
      return copyRecord(next);
    },

    async revoke(sid, reason) {
      const rec = map.get(sid);
      if (!rec) {
        return false;
      }
      revokeRecord(rec, reason);
      return true;
    },

    async consume(sid, reason) {
      const rec = map.get(sid);
      if (!rec || rec.revoked) {
        return false;
      }
      revokeRecord(rec, reason);
      return true;
    },

    async revokeAllForUser(uid, reason) {
      return revokeUserSessions(uid, reason);
    },

    async setUserCutoff(uid, cutoff, ttlMs) {
      const now = Date.now();
      // Entries live for minutes; prune before the map can grow.
      if (cutoffs.size >= 1024) {
        dropExpiredCutoffs(now);
      }
      cutoffs.set(uid, { at: cutoff.at, keep: cutoff.keep ?? null, until: now + ttlMs });
    },

    async getUserCutoff(uid) {
      const entry = cutoffs.get(uid);
      if (!entry) {
        return null;
      }
      if (entry.until <= Date.now()) {
        cutoffs.delete(uid);
        return null;
      }
      return { at: entry.at, keep: entry.keep };
    },

    async revokeAllExcept(uid, keepSid, reason) {
      return revokeUserSessions(uid, reason, keepSid);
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
          out.push(copyRecord(rec));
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
