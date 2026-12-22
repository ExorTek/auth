---
'@exortek/opaque': minor
---

New `ErrorCode.STORE_ERROR` (500). Redis store: a failing Redis command is now `OpaqueError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error.
