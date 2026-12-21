---
'@exortek/crypto': patch
---

`sign` now throws a `CryptoError` with code `INVALID_KEY` when OpenSSL refuses a key that passed the type and size checks, such as an RSA-PSS key restricted to one digest used with another. Before, the raw OpenSSL `Error` escaped, so `err instanceof CryptoError` was false. The original error is on `cause`.
