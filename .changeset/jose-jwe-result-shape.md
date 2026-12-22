---
'@exortek/jwe': minor
---

`decrypt` and `decryptJson` results now also carry `header` and `kid`, matching the
`{ header, payload, kid }` shape of `jws` / `jwt` `verify`. `protectedHeader` stays.
