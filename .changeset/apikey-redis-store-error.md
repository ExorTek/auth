---
'@exortek/apikey': patch
---

Redis store: a failing Redis command now rejects with `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error.
