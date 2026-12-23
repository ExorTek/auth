---
"@exortek/challenge": major
---

Replay store: validated counters, custom stores and durations.

**Breaking changes**

- **Breaking:** the counter store behind replay and attempt limits refuses a TTL that is not a positive finite number of milliseconds (`NaN`, `undefined`, a string, `0`), and a Redis reply that is not `[count >= 1, ttl]`, with `STORE_ERROR`. The memory store used to keep such an entry forever.
- **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- The Redis store docs tell ioredis users to set `autoResendUnfulfilledCommands: false`: a counter cannot tell a resent command from a second use.
- The `IncrStore` type is defined once; `./stores` re-exports it.
- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
