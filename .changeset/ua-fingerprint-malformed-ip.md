---
'@exortek/ua': patch
---

`createFingerprint` and `fingerprintRequest` with `subnet: true` no longer throw a `RangeError` on a malformed IPv6-like address
with more than eight groups and a `::`. A client can put such a value in `req.ip` behind `trust proxy`. Fingerprints of
addresses that did not throw before are unchanged.
