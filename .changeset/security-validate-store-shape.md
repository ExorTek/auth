---
'@exortek/security': patch
---

`rateLimit.withBan` now rejects a store without `get`, `incr` and `set` at construction instead of failing on the first denial. Invalid limiter, store and key errors share one wording.
