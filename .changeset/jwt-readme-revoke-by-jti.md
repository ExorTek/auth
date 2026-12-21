---
'@exortek/jwt': patch
---

README: revoke by `jti` or family id, never by the token string or its hash, because ECDSA signatures are malleable.
