---
"@exortek/oauth2": major
---

Authorization server stores and remote fetches: supported Redis clients (code, PAR, refresh, device and revocation stores), Redis Cluster, device code expiry and validated fetch limits.

**Breaking changes**

- **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
- **Breaking:** the Redis store refuses, with `INVALID_ARGUMENT` naming the command, a client that lacks the set commands it needs (`sadd`, `srem`, `smembers`, or their camelCase forms). Such a client used to be accepted and kept no per-user index, so listing and "revoke all" silently did nothing.
- **Behaviour change:** the Redis device store treats a device code past its `expiresAt` as absent, so it cannot be redeemed, and an approve that races the expiry no longer stores the code again without an expiry.
- **Breaking:** the counter store behind replay and attempt limits refuses a TTL that is not a positive finite number of milliseconds (`NaN`, `undefined`, a string, `0`), and a Redis reply that is not `[count >= 1, ttl]`, with `STORE_ERROR`. The memory store used to keep such an entry forever.
- **Breaking:** remote fetches refuse a URL whose scheme is not `http:` or `https:` (for example `data:` or `blob:`) before any request. A `304` response is handed to the caller instead of being reported as a redirect, and a JSON body that starts with a UTF-8 byte order mark now parses.
- **Behaviour change:** client secret and other string comparisons return `false` for a value that is not a string, and compare UTF-16 code units, so two different lone surrogates no longer compare equal.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with an error (`INVALID_ARGUMENT` where the option is validated up front; a plain `Error` from the remaining call sites). It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- `discover(issuer, { timeout })` refuses a `timeout` that is not an integer between 1 and 2147483647 ms with `INVALID_ARGUMENT` before any request; `NaN`, a string or `0` used to fail as a raw `TypeError`.
- Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation.
- Code redemption, refresh rotation and device redemption keep their win when ioredis resends the claim after a dropped connection.
- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
