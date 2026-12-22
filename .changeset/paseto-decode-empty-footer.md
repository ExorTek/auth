---
'@exortek/paseto': patch
---

`decode` now refuses a token with an empty footer segment (`v4.local.<body>.`)
with `INVALID_TOKEN`, as `decrypt` and `verify` already did.
