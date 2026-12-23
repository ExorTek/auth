---
"@exortek/security": major
---

Rate-limit Redis store: supported clients and validated replies.

**Breaking changes**

- **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
- **Breaking:** the Redis rate-limit store refuses a reply that is not `[count >= 1, ttl]` with `STORE_ERROR`. A malformed reply used to read as count 0, which is under every limit.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
