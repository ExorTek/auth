---
"@exortek/paseto": major
---

Redis and memory stores for refresh tokens and revocation: supported clients, Redis Cluster, strict delete filters and copied records.

**Breaking changes**

- **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
- **Breaking:** on a Redis Cluster client, adding a token that belongs to a family fails with `STORE_ERROR` when the client has no `sadd` / `sAdd`. The family index used to be skipped silently, so revoking the family missed the token.
- **Breaking:** `deleteAll({})` and a filter with an `undefined` value throw `STORE_ERROR` in the memory and the Redis store. They used to match every record, so a filter built from an unset variable deleted all revocations.
- **Behaviour change:** the memory store with `gc: { strategy: 'lru' }` and no `maxSize` is capped at 1,000,000 records instead of growing without bound.
- **Breaking:** the memory store copies metadata in and out, so a returned record is no longer the live object. Metadata that cannot be copied with `structuredClone` is refused with `STORE_ERROR`.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation. Refresh rotation still runs one script over several keys and is not supported on a cluster.
- A `markUsed` or `rotate` that ioredis sends again after a dropped connection no longer reads as reuse of the refresh token, which used to revoke the whole family.
- Adding a family member to Redis is one script instead of three round trips. Stale index members are removed with one `SREM` per batch.
- `deleteAll` by metadata finds the keys of an ioredis client created with a `keyPrefix`.
- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
