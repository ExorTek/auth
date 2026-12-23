---
"@exortek/jwe": major
---

Released as a major version. Changes filed as minor since 2.0.0 break existing callers: `expiresIn` values from 1 to 999 throw, JWKs whose `use`, `alg` or `key_ops` do not fit are refused, RSA-OAEP keys under 2048 bits are refused on decrypt, and every `DECRYPTION_FAILED` message changed. Upgrade notes: https://auth.memet.dev/jwe/upgrading
