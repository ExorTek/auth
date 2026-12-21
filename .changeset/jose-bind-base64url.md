---
'@exortek/jws': patch
'@exortek/jwe': patch
'@exortek/jwt': patch
'@exortek/jwk': patch
'@exortek/paseto': patch
---

Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
