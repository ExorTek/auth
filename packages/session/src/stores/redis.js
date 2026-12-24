import { isString } from '@exortek/shared/predicates';
import { createRedisRecordStore } from '@exortek/shared/record-store';

import { ErrorCode, SessionError } from '../errors.js';
import { invalidArgument } from '../internal/guards.js';
import { markRevoked } from '../internal/revoke.js';

/** @type {import('@exortek/shared/store-error').WrapRuntimeFn} */
const storeError = (message, extra) => new SessionError(ErrorCode.STORE_ERROR, message, extra);

// Records, tombstones and index entries all expire with the session.
const remainingMs = (/** @type {Record<string, any>} */ record) => Math.max(1, record.expiresAt - Date.now());

/**
 * @typedef {import('./memory.js').SessionStore} SessionStore
 * @typedef {import('./memory.js').SessionRecord} SessionRecord
 */

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='sess:']
 *   Prefix for session keys — final key is `<prefix><sid>`. Reverse
 *   user index lives under `<prefix>u:sess:<uid>`; revocation tombstones
 *   under `<prefix>rev:<sid>`.
 * @property {boolean} [publishRevocations=false]
 *   When true, revocations are published to the `<prefix>events`
 *   channel via `PUBLISH`. Other workers can subscribe to invalidate
 *   their per-request caches. Requires a Redis client that supports
 *   `.publish(channel, message)` (ioredis + node-redis both do).
 * @property {string} [channel]
 *   Override for the pub/sub channel. Defaults to `<keyPrefix>events`.
 * @property {'ioredis' | 'node-redis'} [dialect]
 *   Which driver the client is, for `eval` and `SET` arguments. Detected when
 *   omitted; give it for a wrapper (metrics, tracing) that hides the driver.
 */

/**
 * Redis session store. Takes an `ioredis` or `node-redis@4+` client; any
 * other client is refused.
 * MGET is used when the client has it. The user index's expiry is extended
 * with a small Lua script (`eval`), or PTTL / PEXPIRE without it.
 *
 * A failed command rejects with `SessionError` `STORE_ERROR` (driver error
 * on `cause`). The index-TTL bump and `PUBLISH` are best-effort and never
 * fail a write.
 *
 * Layout:
 *   `<prefix><sid>`          — JSON blob of the session record
 *   `<prefix>rev:<sid>`      — revocation tombstone (see below)
 *   `<prefix>u:sess:<uid>`   — SADD-set of sids belonging to the user
 *   `<prefix>rb:<uid>`       — per-user revocation cut-off (see `setUserCutoff`)
 *   `<prefix>seen:<sid>`     — last-seen time written by the rolling touch, read with the record
 *   `<prefix>events`         — PUB/SUB channel for revocation events (optional)
 *
 * Every write sets an EXPIRE to the record's absolute TTL so revoked /
 * expired records naturally fall out of the DB — no sweep loop needed.
 *
 * **Why tombstones:** `update()` is a read-modify-write (GET → SET), so
 * a concurrent `revoke()` on another worker could be overwritten by an
 * in-flight update carrying the pre-revoke copy — silently un-revoking
 * the session. Revocations are therefore written to a separate
 * `<prefix>rev:<sid>` key that no update path ever touches; `get()` and
 * `listByUser()` overlay it onto the record. A revocation can never be
 * lost to a lost-update race. (Session IDs are base64url, so they can
 * never collide with the `rev:` / `u:` sub-prefixes.)
 *
 * @param {import('@exortek/shared/types').RedisLike} client
 * @param {RedisStoreOptions} [options]
 * @returns {SessionStore & { channel: string }}
 */
export function redisStore(client, options = {}) {
  const keyPrefix = options.keyPrefix ?? 'sess:';
  const publishRevocations = options.publishRevocations === true;
  const channel = options.channel ?? `${keyPrefix}events`;

  const records = createRedisRecordStore(client, {
    kind: 'sess',
    idField: 'sid',
    indexField: 'uid',
    keyPrefix,
    tombstones: true,
    ttl: true,
    bestEffortIndexTtl: true,
    dialect: options.dialect,
    // The rolling touch writes lastSeenAt to its own key: rewriting the
    // record from the copy verify() read would undo a change another worker
    // made in between (a role removed, a fresh-auth stamp).
    touch: { field: 'lastSeenAt', prefix: 'seen:' },
    wrap: msg => invalidArgument(`redisStore.client: ${msg}`),
    wrapRuntime: storeError,
    applyTombstone(record, tomb) {
      record.revoked = true;
      if (isString(tomb.reason) && record.revokedReason === undefined) {
        record.revokedReason = tomb.reason;
      }
      return record;
    },
  });

  const tombstone = (/** @type {string | undefined} */ reason) => ({ reason: reason ?? null, at: Date.now() });
  // Session ids are base64url, so `rb:` never collides with a record key.
  const cutoffKey = (/** @type {string} */ uid) => `${keyPrefix}rb:${uid}`;

  /**
   * @param {string} sid
   * @param {string} [reason]
   */
  async function publish(sid, reason) {
    if (!publishRevocations || typeof client.publish !== 'function') {
      return;
    }
    try {
      await client.publish(channel, JSON.stringify({ type: 'revoke', sid, reason, at: Date.now() }));
    } catch {
      // A failed publish must not fail the revoke — degrade gracefully.
    }
  }

  /**
   * @param {Record<string, any>} record
   * @param {string} [reason]
   */
  async function revokeRecord(record, reason) {
    await records.revokeRecord(record, tombstone(reason), target => markRevoked(target, reason), remainingMs(record));
    await publish(record.sid, reason);
  }

  /**
   * @param {string} uid
   * @param {string | undefined} reason
   * @param {(sid: string) => boolean} matches
   */
  async function revokeMatching(uid, reason, matches) {
    const pairs = await records.fetchIndexRecords(uid);
    const targets = pairs
      .filter(([sid]) => matches(sid))
      .map(([, record]) => /** @type {Record<string, any>} */ (record))
      .filter(record => record && !record.revoked);
    await Promise.all(targets.map(record => revokeRecord(record, reason)));
    return targets.length;
  }

  // A revocation is permanent, so a revoked sid can leave the user's index
  // and the next count is answered from SCARD again.
  /**
   * @param {string} uid
   * @param {[string, Record<string, any> | null][]} pairs
   */
  async function pruneRevoked(uid, pairs) {
    const revoked = pairs.filter(([, record]) => record?.revoked);
    await Promise.all(revoked.map(([sid]) => records.indexRemove(uid, sid)));
  }

  // Local functions, not `this.x`, so methods work when destructured.
  /**
   * @param {string} uid
   * @returns {Promise<SessionRecord[]>}
   */
  async function listByUser(uid) {
    const pairs = await records.fetchIndexRecords(uid);
    await pruneRevoked(uid, pairs);
    const now = Date.now();
    const out = /** @type {SessionRecord[]} */ (
      pairs.map(([, record]) => record).filter(record => record && !record.revoked && record.expiresAt > now)
    );
    out.sort((a, b) => b.lastSeenAt - a.lastSeenAt);
    return out;
  }

  return {
    channel,

    async get(sid) {
      return /** @type {Promise<SessionRecord | null>} */ (records.getById(sid));
    },

    async put(record) {
      if (!record || typeof record.sid !== 'string') {
        throw invalidArgument('redisStore.put.record.sid must be a string');
      }
      await records.put(record, remainingMs(record));
    },

    // A patch of only `lastSeenAt` (the rolling touch) goes to the touch key
    // and never rewrites the record; `current` (the record the caller just
    // read) saves the read on that hot path. Any other patch is merged into
    // a fresh read and written only if the record did not change meanwhile,
    // so two crossing updates both land.
    async update(sid, patch, current) {
      const keys = Object.keys(patch ?? {});
      if (keys.length === 1 && keys[0] === 'lastSeenAt' && typeof patch.lastSeenAt === 'number') {
        const base = current?.sid === sid ? current : await records.getById(sid);
        if (!base) {
          return null;
        }
        await records.touch(sid, patch.lastSeenAt, remainingMs(base));
        return /** @type {SessionRecord} */ ({ ...base, lastSeenAt: Math.max(base.lastSeenAt, patch.lastSeenAt) });
      }
      return /** @type {Promise<SessionRecord | null>} */ (records.update(sid, patch, remainingMs));
    },

    async revoke(sid, reason) {
      const existing = await records.getById(sid);
      if (!existing) {
        return false;
      }
      await revokeRecord(existing, reason);
      return true;
    },

    // Atomic single-claim revoke for rotation: of any number of workers racing
    // on one sid exactly one sees `true`. `revoke()` cannot give that
    // guarantee — it is a plain overwrite, so every racer "succeeds".
    async consume(sid, reason) {
      const existing = await records.getById(sid);
      if (!existing || existing.revoked) {
        return false;
      }
      const ttlMs = remainingMs(existing);
      if (!(await records.claimTombstone(sid, tombstone(reason), ttlMs))) {
        return false;
      }
      markRevoked(existing, reason);
      await records.writeRecord(existing, ttlMs);
      await publish(sid, reason);
      return true;
    },

    async revokeAllForUser(uid, reason) {
      return revokeMatching(uid, reason, () => true);
    },

    async setUserCutoff(uid, cutoff, ttlMs) {
      await records.helpers.setWithTTL(
        cutoffKey(uid),
        JSON.stringify({ at: cutoff.at, keep: cutoff.keep ?? null }),
        ttlMs,
      );
    },

    async getUserCutoff(uid) {
      const [raw] = await records.helpers.mget([cutoffKey(uid)]);
      if (raw == null) {
        return null;
      }
      // An unreadable cut-off still revokes: it must not let a session back in.
      const parsed = records.helpers.parseRecord(raw) ?? {};
      return {
        at: typeof parsed.at === 'number' ? parsed.at : Number.MAX_SAFE_INTEGER,
        keep: typeof parsed.keep === 'string' ? parsed.keep : null,
      };
    },

    async revokeAllExcept(uid, keepSid, reason) {
      return revokeMatching(uid, reason, sid => sid !== keepSid);
    },

    listByUser,

    // Every live session is in the index, so its size is an upper bound and,
    // with `hint.limit`, one SCARD answers: a manager at the limit reads
    // listByUser next, so reading the records here too would read them
    // twice. Otherwise read the records, and drop revoked sids.
    async countActive(uid, hint) {
      if (hint?.limit !== undefined) {
        const size = await records.indexSize(uid);
        if (size !== null) {
          return size;
        }
      }
      const pairs = await records.fetchIndexRecords(uid);
      await pruneRevoked(uid, pairs);
      const now = Date.now();
      return pairs.filter(([, record]) => record && !record.revoked && record.expiresAt > now).length;
    },
  };
}
