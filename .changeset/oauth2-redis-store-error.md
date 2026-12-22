---
'@exortek/oauth2': minor
---

New `ErrorCode.STORE_ERROR` (500). Redis refresh and replay stores: EVAL failures and other failing Redis commands are now `OAuth2Error` `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error. A missing or incomplete client now throws `INVALID_ARGUMENT` instead of a `TypeError`.
