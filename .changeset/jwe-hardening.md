---
'@exortek/jwe': minor
---

Harden JWE key and header handling. Behaviour changes (fail-closed):

- RSA-OAEP decrypt enforces the same 2048-bit modulus minimum as encrypt.
- JWK keys are checked before use: `use` must be `enc`, `alg` must match the JWE `alg`, and `key_ops` must permit the operation (`INVALID_KEY`).
- Bare `ECDH-ES` rejects a non-empty Encrypted Key segment, like `dir`.
- `crit` rejects empty arrays, duplicates and spec-defined names (`enc`, `alg`, ...) on both encrypt and decrypt, and `encrypt`/`encryptJson` now require every listed name to be present in the header.
- `decryptJson` throws `INVALID_TOKEN` for a non-object recipient instead of a raw `TypeError`.
- Every `DECRYPTION_FAILED` now carries the same message (`decryption failed`); the specific reason moved to `cause`.
- `alg` / `enc` lookups use own-property checks, so `constructor`, `toString` and `__proto__` give `UNSUPPORTED_ALGORITHM` / `UNSUPPORTED_ENCRYPTION`.
