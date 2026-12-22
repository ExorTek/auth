---
'@exortek/security': patch
---

Rate-limit memory store: a bad `maxKeys` or `sweepMs` now throws `SecurityError` `INVALID_ARGUMENT` instead of a `TypeError`.
