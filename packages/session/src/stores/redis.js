import { isArray, isString } from '@exortek/shared/predicates';
import { assertRedisClient } from '@exortek/shared/redis-guard';
import { createRedisHelpers } from '@exortek/shared/redis-helpers';
import { runStoreOp } from '@exortek/shared/store-error';

import { ErrorCode, SessionError } from '../errors.js';
import { invalidArgument } from '../internal/guards.js';

const storeError = (message, extra) => new SessionError(ErrorCode.STORE_ERROR, message, extra);

// Every command goes through this, so no driver error leaves the store raw.
const guard = (label, operation) => runStoreOp(label, storeError, operation);

/**
 * @typedef {import('./memory.js').SessionStore} SessionStore
 * @typedef {import('./memory.js').SessionRecord} SessionRecord
 */

/**
 * @typedef {object} RedisStoreOptions
 * @property {string} [keyPrefix='sess:']
 *   Prefix for session keys — final key is `<prefix><sid>`. Reverse
 *   user index lives under `<prefix>u:<uid>`; revocation tombstones
 *   under `<prefix>rev:<sid>`.
 * @property {boolean} [publishRevocations=false]
 *   When true, revocations are published to the `<prefix>events`
 *   channel via `PUBLISH`. Other workers can subscribe to invalidate
 *   their per-request caches. Requires a Redis client that supports
 *   `.publish(channel, message)` (ioredis + node-redis both do).
 * @property {string} [channel]
 *   Override for the pub/sub channel. Defaults to `<keyPrefix>events`.
 */

/**
 * Redis session store. Works with any client that exposes the SET / GET /
 * DEL / SADD / SREM / SMEMBERS / PUBLISH commands — verified against
 * `ioredis` and `node-redis@4+`. The store never uses Lua scripts, so
 * `@upstash/redis` (HTTP client) also works. MGET / PEXPIRE are used
 * when the client supports them and gracefully skipped otherwise.
 *
 * A failed command rejects with `SessionError` `STORE_ERROR` (driver error
 * on `cause`). The index-TTL bump and `PUBLISH` are best-effort and never
 * fail a write.
 *
 * Layout:
 *   `<prefix><sid>`          — JSON blob of the session record
 *   `<prefix>rev:<sid>`      — revocation tombstone (see below)
 *   `<prefix>u:<uid>`        — SADD-set of sids belonging to the user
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
 * @param {any} client
 * @param {RedisStoreOptions} [options]
 * @returns {SessionStore & { channel: string }}
 */
export function redisStore(client, options = {}) {
  assertRedisClient(client, ['get', 'set', 'del'], msg => invalidArgument(`redisStore.client: ${msg}`));
  const keyPrefix = options.keyPrefix ?? 'sess:';
  const publishRevocations = options.publishRevocations === true;
  const channel = options.channel ?? `${keyPrefix}events`;

  const sidKey = sid => `${keyPrefix}${sid}`;
  const revKey = sid => `${keyPrefix}rev:${sid}`;
  const userKey = uid => `${keyPrefix}u:${uid}`;

  const helpers = createRedisHelpers(client);

  function applyTombstone(record, rawTombstone) {
    if (!record || !rawTombstone) {
      return record;
    }
    record.revoked = true;
    const tomb = helpers.parseRecord(rawTombstone);
    if (tomb && isString(tomb.reason) && record.revokedReason === undefined) {
      record.revokedReason = tomb.reason;
    }
    return record;
  }

  async function readRecord(sid) {
    const [rawRecord, rawTombstone] = await guard('redisStore.get: MGET', () =>
      helpers.mget([sidKey(sid), revKey(sid)]),
    );
    const record = helpers.parseRecord(rawRecord);
    return record ? applyTombstone(record, rawTombstone) : null;
  }

  async function writeRecord(record, ttlMs) {
    const value = JSON.stringify(record);
    await guard('redisStore.write: SET', () => helpers.setWithTTL(sidKey(record.sid), value, ttlMs));
  }

  async function writeTombstone(sid, reason, ttlMs) {
    const value = JSON.stringify({ reason: reason ?? null, at: Date.now() });
    await guard('redisStore.revoke: SET', () => helpers.setWithTTL(revKey(sid), value, ttlMs));
  }

  /**
   * Extend (never shorten) the user-index TTL so the `u:<uid>` set
   * falls out of Redis once its longest-lived session has expired.
   * Uses `PEXPIRE … GT` on Redis ≥ 7; falls back to a PTTL check on
   * older servers; silently no-ops on clients without pexpire.
   */
  async function bumpIndexTtl(uid, ttlMs) {
    const pexpire = client.pexpire?.bind(client) ?? client.pExpire?.bind(client);
    if (!pexpire) {
      return;
    }
    const key = userKey(uid);
    const px = Math.max(1, Math.ceil(ttlMs));
    const pttl = client.pttl?.bind(client) ?? client.pTTL?.bind(client);
    try {
      const applied = await pexpire(key, px, 'GT');
      if (applied === 1 || applied === true) {
        return;
      }
      if (pttl && (await pttl(key)) === -1) {
        await pexpire(key, px);
      }
      return;
    } catch {
      // Redis < 7 or a client that doesn't pass the GT flag through.
    }
    try {
      const current = pttl ? await pttl(key) : -1;
      if (typeof current !== 'number' || current < px) {
        await pexpire(key, px);
      }
    } catch {
      // Index TTL is an optimisation — never fail the write for it.
    }
  }

  async function indexAdd(uid, sid, ttlMs) {
    await guard('redisStore.index: SADD', () => helpers.sadd(userKey(uid), sid));
    await bumpIndexTtl(uid, ttlMs);
  }

  async function indexRemove(uid, sid) {
    await guard('redisStore.index: SREM', () => helpers.srem(userKey(uid), sid));
  }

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

  async function fetchUserRecords(uid) {
    const sids = await guard('redisStore.listByUser: SMEMBERS', () => helpers.smembers(userKey(uid)));
    if (!isArray(sids) || sids.length === 0) {
      return [];
    }
    const raw = await guard('redisStore.listByUser: MGET', () =>
      helpers.mget([...sids.map(sidKey), ...sids.map(revKey)]),
    );
    const out = [];
    const pruneOps = [];
    for (let i = 0; i < sids.length; i++) {
      const record = helpers.parseRecord(raw[i]);
      if (!record) {
        pruneOps.push(indexRemove(uid, sids[i]));
        out.push([sids[i], null]);
        continue;
      }
      out.push([sids[i], applyTombstone(record, raw[sids.length + i])]);
    }
    await Promise.all(pruneOps);
    return out;
  }

  async function revokeRecord(record, reason) {
    const ttlMs = Math.max(1, record.expiresAt - Date.now());
    await writeTombstone(record.sid, reason, ttlMs);
    record.revoked = true;
    if (reason) {
      record.revokedReason = reason;
    }
    await writeRecord(record, ttlMs);
    await publish(record.sid, reason);
  }

  // Local functions, not `this.x`, so methods work when destructured.
  async function listByUser(uid) {
    const pairs = await fetchUserRecords(uid);
    const now = Date.now();
    const out = pairs.map(([, rec]) => rec).filter(rec => rec && !rec.revoked && rec.expiresAt > now);
    out.sort((a, b) => b.lastSeenAt - a.lastSeenAt);
    return out;
  }

  return {
    channel,

    async get(sid) {
      return readRecord(sid);
    },

    async put(record) {
      if (!record || typeof record.sid !== 'string') {
        throw invalidArgument('redisStore.put.record.sid must be a string');
      }
      const ttlMs = Math.max(1, record.expiresAt - Date.now());
      // The record and its user-index entry are independent writes — send
      // them together instead of one round trip after the other.
      await Promise.all([
        writeRecord(record, ttlMs),
        record.uid != null ? indexAdd(record.uid, record.sid, ttlMs) : undefined,
      ]);
    },

    // `current` (the record the caller just read) saves the re-read on the
    // hot rolling-touch path. A revocation is a separate tombstone key, so
    // writing over a stale copy can never un-revoke a session.
    async update(sid, patch, current) {
      const existing = current !== undefined && current?.sid === sid ? current : await readRecord(sid);
      if (!existing) {
        return null;
      }
      const next = { ...existing, ...patch };
      const ttlMs = Math.max(1, next.expiresAt - Date.now());
      if (patch.uid !== undefined && patch.uid !== existing.uid) {
        if (existing.uid != null) {
          await indexRemove(existing.uid, sid);
        }
        if (next.uid != null) {
          await indexAdd(next.uid, sid, ttlMs);
        }
      }
      await writeRecord(next, ttlMs);
      return next;
    },

    async revoke(sid, reason) {
      const existing = await readRecord(sid);
      if (!existing) {
        return false;
      }
      await revokeRecord(existing, reason);
      return true;
    },

    // Atomic single-claim revoke for rotation: the tombstone is written with
    // `SET … NX`, so of any number of workers racing on one sid exactly one
    // sees `true`. `revoke()` cannot give that guarantee — it is a plain
    // overwrite, so every racer "succeeds".
    async consume(sid, reason) {
      const existing = await readRecord(sid);
      if (!existing || existing.revoked) {
        return false;
      }
      const ttlMs = Math.max(1, existing.expiresAt - Date.now());
      const tombstone = JSON.stringify({ reason: reason ?? null, at: Date.now() });
      const claimed = await guard('redisStore.consume: SET NX', () =>
        helpers.setIfAbsent(revKey(sid), tombstone, ttlMs),
      );
      if (!claimed) {
        return false;
      }
      existing.revoked = true;
      if (reason) {
        existing.revokedReason = reason;
      }
      await writeRecord(existing, ttlMs);
      await publish(sid, reason);
      return true;
    },

    async revokeAllForUser(uid, reason) {
      const pairs = await fetchUserRecords(uid);
      const targets = pairs.map(([, rec]) => rec).filter(rec => rec && !rec.revoked);
      await Promise.all(targets.map(rec => revokeRecord(rec, reason)));
      return targets.length;
    },

    async revokeAllExcept(uid, keepSid, reason) {
      const pairs = await fetchUserRecords(uid);
      const targets = pairs
        .filter(([sid]) => sid !== keepSid)
        .map(([, rec]) => rec)
        .filter(rec => rec && !rec.revoked);
      await Promise.all(targets.map(rec => revokeRecord(rec, reason)));
      return targets.length;
    },

    listByUser,

    async countActive(uid) {
      const list = await listByUser(uid);
      return list.length;
    },
  };
}
