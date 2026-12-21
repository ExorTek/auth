---
'@exortek/jwe': patch
---

`decryptJson` now rethrows a key resolver's own failure (any error that is not a `JweError`, such as a key-store outage) instead of swallowing it and reporting `KEY_NOT_FOUND`. A resolver that reports a missing key still lets the next recipient be tried. This matches `decrypt`.
