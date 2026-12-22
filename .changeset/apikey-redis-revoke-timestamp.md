---
'@exortek/apikey': patch
---

The Redis store now reports the revocation time stored in the tombstone as `revokedAt`. Before, a record overwritten by a concurrent update showed the time of each read instead.
