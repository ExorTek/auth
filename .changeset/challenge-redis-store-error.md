---
'@exortek/challenge': patch
---

Redis store: EVAL failures are now `STORE_ERROR` (500, driver error on `cause`) instead of `INVALID_ARGUMENT`. `verifyChallenge` still returns `store_unavailable`.
