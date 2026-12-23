---
"@exortek/apikey": major
---

Released as a major version. Changes filed as minor since 1.2.0 break existing callers: the middleware no longer returns the failure reason and renames its 403 body, and `revokeApiKey`, `revokeAllForUser`, `listApiKeys` and `rehashApiKey` throw `STORE_ERROR` instead of the driver error. Upgrade notes: https://auth.memet.dev/apikey/upgrading
