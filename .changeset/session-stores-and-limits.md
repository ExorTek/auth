---
"@exortek/session": major
---

Redis store: supported clients, Redis Cluster and a closed update race.

**Breaking changes**

- **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
- **Breaking:** the Redis store refuses, with `INVALID_ARGUMENT` naming the command, a client that lacks the set commands it needs (`sadd`, `srem`, `smembers`, or their camelCase forms). Such a client used to be accepted and kept no per-user index, so listing and "revoke all" silently did nothing.
- **Behaviour change:** an update of a Redis record that expires between the read and the write no longer brings it back without an expiry (`SET … KEEPTTL XX`); the update then reads as not found.
- **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation.
- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
