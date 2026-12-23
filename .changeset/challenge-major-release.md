---
"@exortek/challenge": major
---

Released as a major version. Changes filed as minor since 2.0.0 break existing callers: empty-string `userId`, `method`, `step` or `next` now throw, a full memory store reports `store_full` instead of `store_unavailable`, and a bad `prefix` throws `INVALID_PREFIX` instead of `INVALID_ARGUMENT`. Upgrade notes: https://auth.memet.dev/challenge/upgrading
