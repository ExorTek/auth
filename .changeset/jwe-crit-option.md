---
'@exortek/jwe': minor
---

`encrypt` and `encryptJson` take a dedicated `crit` option, the same one `@exortek/jwt` and `@exortek/jws` `sign` take; `crit` in `options.header` keeps working, and naming it in both places is refused. `decrypt` and `decryptJson` now read `knownCriticalHeaders` once, so a single-use iterable such as a generator works for every recipient.
