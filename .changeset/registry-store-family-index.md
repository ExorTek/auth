---
'@exortek/jwt': minor
'@exortek/paseto': minor
---

Revoking a refresh-token family (`deleteAll({ familyId })`, used by reuse detection and logout-everywhere) no longer scans every record. The memory store keeps a family index, and the Redis store keeps a `<prefix>~fam~<familyId>` set with a TTL; before, one replay walked the whole store (a full keyspace `SCAN` + `MGET` on Redis), which any logged-in user could trigger repeatedly. Families written before this release have no Redis index, so their first revoke still falls back to one scan. Behaviour change: the memory store's default `maxSize` is now `1_000_000` and a full store rejects new records with `STORE_ERROR` instead of growing without bound (expired records are swept first). `gc.strategy: 'lru'` keeps its evict-oldest behaviour and stays unbounded unless you set `maxSize`.
