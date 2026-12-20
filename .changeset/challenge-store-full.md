---
'@exortek/challenge': minor
---

Security: report a full memory store as `store_full`, and correct the docs.

`verifyChallenge` now returns `reason: 'store_full'` when the memory store has no room for a new single-use marker, instead of `store_unavailable`, so a capacity problem can be told apart from an outage. The memory store never evicts a live marker (that would reopen the token's replay window); the README and docstring wrongly described LRU eviction. They now explain how to size `maxKeys` (peak ceremonies per second times the token TTL), and recommend rate-limiting the endpoints that mint and consume tokens and using Redis in production. **Behaviour change:** code that matched `store_unavailable` for a full store should also handle `store_full`.
