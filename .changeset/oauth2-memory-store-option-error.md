---
'@exortek/oauth2': patch
---

In-memory server stores: a bad `maxKeys` now throws `OAuth2Error` `INVALID_ARGUMENT` instead of a `TypeError`.
