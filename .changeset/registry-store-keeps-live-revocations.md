---
'@exortek/jwt': minor
'@exortek/paseto': minor
---

The memory store never forgets a live revocation to make room. A full blacklist now rejects new entries with `STORE_ERROR` instead of silently dropping old ones.

With `gc: { strategy: 'lru' }`, only refresh records that were never rotated are evicted at `maxSize`. Blacklist entries, family tombstones and used refresh records stay until they expire. If only those remain, `add` throws `STORE_ERROR`. Raise `maxSize` or use the Redis store if you hit this.

A `maxSize` that is not a positive integer is now rejected when the store is created.
