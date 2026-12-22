---
'@exortek/magic-link': patch
---

Redis `consume` / `revokeByEmail` no longer re-encode the record through `cjson`, which turned empty arrays in
`metadata` into objects and rounded long numbers in the stored record.

Needs Redis server 6.0 or later (`SET … KEEPTTL`), as the oauth2, security and shared Redis stores already do.
