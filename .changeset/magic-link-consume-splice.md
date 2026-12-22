---
'@exortek/magic-link': patch
---

Redis `consume` / `revokeByEmail` no longer re-encode the record through `cjson`, which turned empty arrays in
`metadata` into objects and rounded long numbers in the stored record.
