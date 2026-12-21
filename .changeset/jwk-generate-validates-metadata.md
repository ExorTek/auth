---
'@exortek/jwk': patch
---

`generate` validates `kid`, `use`, `alg` and `key_ops` before generating a key, as `exportJWK` already did. An invalid `use` or a non-array `key_ops` now throws `INVALID_ARGUMENT` instead of producing a malformed JWK. Both functions share one metadata schema.
