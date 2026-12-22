---
'@exortek/magic-link': patch
---

Redis store: EVAL failures are now `STORE_ERROR` (500, driver error on `cause`) instead of `INVALID_ARGUMENT`. Other failing Redis commands, `consume` included, also reject with `STORE_ERROR` instead of the raw driver error.
