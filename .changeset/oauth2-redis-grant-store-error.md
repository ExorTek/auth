---
'@exortek/oauth2': patch
---

Redis auth-code, PAR, device and revocation stores: a failing Redis command is now `OAuth2Error` `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error.
