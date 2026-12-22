---
'@exortek/session': minor
---

New `ErrorCode.STORE_ERROR` (500). Redis store: a failing Redis command is now `SessionError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error.
