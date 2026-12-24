---
'@exortek/password': minor
---

`policy()` now skips `userInfo` entries shorter than 3 characters (matching `strength()`) instead of throwing `INVALID_ARGUMENT`.
