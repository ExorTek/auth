/**
 * What the memory store drops, and in which order: expired / revoked entries
 * on each sweep, and a victim when the store is full.
 */

/**
 * @typedef {import('../memory.js').SessionRecord} SessionRecord
 */

/**
 * @param {Map<string, SessionRecord>} map  sid → record, least-recently-seen first.
 * @param {ReturnType<typeof import('./session-index.js').createSessionIndex>} index
 * @param {number} maxSessions
 */
export function createEviction(map, index, maxSessions) {
  let lastSweepAt = 0;

  const sweep = () => {
    const now = Date.now();
    lastSweepAt = now;
    for (const [sid, rec] of map) {
      if (rec.revoked || rec.expiresAt <= now) {
        index.evict(sid);
      }
    }
  };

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
    const anonymousSid = index.oldestAnonymous();
    if (anonymousSid !== undefined) {
      index.evict(anonymousSid);
      return;
    }
    // Next, make the busiest user pay: otherwise one account logging in
    // over and over pushes everyone else's sessions out.
    const busiestSid = index.busiestUserOldest();
    if (busiestSid !== undefined) {
      index.evict(busiestSid);
      return;
    }
    // Nobody holds more than one session, so fall back to the global LRU.
    // The map is kept in least-recently-seen order (update() re-inserts
    // on touch), so its first key is the LRU session.
    const oldest = map.keys().next();
    if (!oldest.done) {
      index.evict(oldest.value);
    }
  }

  return { sweep, ensureRoom };
}
