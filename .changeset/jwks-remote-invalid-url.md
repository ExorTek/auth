---
'@exortek/jwks': patch
---

`createRemoteJWKS` throws `JwksError` with code `INVALID_ARGUMENT` for an unparsable URI instead of a raw `TypeError` (`ERR_INVALID_URL`). The original error is kept as `cause`.
