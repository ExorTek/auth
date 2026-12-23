---
"@exortek/session": major
---

Impersonation, claims and Redis store hardening.

- **Breaking:** an impersonation session ends when its admin is revoked: `verify()` denies it with `'impersonator-revoked'` when it started before the admin's revocation cut-off, and that cut-off is kept for at least `impersonationTtl`. `markFresh()` inside an impersonation session throws `FORBIDDEN`.
- **Breaking:** claims must be JSON data (plain objects, arrays, strings, finite numbers, booleans, `null`) of at most `maxClaimsBytes` (default 16 KiB) once serialised; `issue()`, `impersonate()` and `rotate()` throw `INVALID_ARGUMENT` for anything else, where a `Map`, class instance or function was stored and read back changed. A `Date` is stored as its ISO string on both stores.
- **Breaking:** `req.sessions` is the manager seen through the request, no longer the manager object itself (the manager is its prototype; the adapters still return it). `issue()`, and `rotate()`, `upgrade()`, `impersonate()` and `revoke()` called for the request, update `req.session` to the session the response sets (`null` after a revoke), as does `clearSessionCookie()`.
- **Breaking:** on the Redis store, `verify()`'s rolling touch writes `lastSeenAt` under its own `seen:` key instead of rewriting the record, so a concurrent change (a demotion, a `markFresh()` stamp) is no longer undone; other updates go through a compare-and-set. An older version running against the same Redis does not read the `seen:` key: upgrade every process together.
- Revoked records no longer count toward `concurrentLimit` in the memory store.
- `issue()` at `concurrentLimit` reads the user's sessions once and evicts every one past the limit from that list; the memory store clones only object values on read.
- `redisStore(client, { dialect: 'ioredis' | 'node-redis' })` for a client wrapper the store cannot recognise.
- The Fastify plugin declares the Fastify range it supports (`^4.28.0 || ^5.0.0`).
