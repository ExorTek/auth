---
'@exortek/jws': patch
'@exortek/jwt': patch
'@exortek/jwe': patch
'@exortek/paseto': patch
---

Share one token-size guard across the token packages. `@exortek/jwe` now measures a compact token in UTF-8 bytes, as its siblings and its own JSON path already did, instead of UTF-16 characters; the `TOKEN_TOO_LARGE` message says "bytes" accordingly. The default limits (8192 bytes compact, 65536 bytes JSON) are unchanged.
