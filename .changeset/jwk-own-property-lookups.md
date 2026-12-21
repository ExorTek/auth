---
'@exortek/jwk': patch
---

`thumbprint`, `canonicalise` and `validate` look up `kty`, `crv` and the digest with `Object.hasOwn`, so `constructor` / `__proto__` / `toString` now fail with `UNSUPPORTED_KTY`, `UNSUPPORTED_CURVE` or `UNSUPPORTED_ALGORITHM` instead of a `TypeError` or a raw OpenSSL error.
