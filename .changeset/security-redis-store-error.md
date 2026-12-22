---
'@exortek/security': minor
---

New `ErrorCode.STORE_ERROR` (500). Redis rate-limit store: a failing Redis command is now `SecurityError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error. The limiter still fails the check; it does not let the request through.
