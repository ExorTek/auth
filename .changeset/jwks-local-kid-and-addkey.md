---
'@exortek/jwks': minor
---

**Behaviour change.** A local key set now defaults a generated key's `kid` to its RFC 7638 thumbprint instead of `alg-<time>-<counter>`, which two instances could mint for different keys. `addKey` checks the key at once (valid private JWK, `use` absent or `sig`, `alg` that fits the key type and curve) and throws `INVALID_ARGUMENT`, instead of publishing a bad key that only failed at first `resolve`. A key whose `alg` differs from the token's is reported as the new `ALG_MISMATCH` code (401) instead of `KID_NOT_FOUND`.
