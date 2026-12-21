---
'@exortek/jwk': minor
---

**Behaviour change.** `generate('oct')` returns `{ secretJwk, privateJwk }` and no longer a `publicJwk`: a symmetric key has no public half, and handing the secret back under that name invited publishing it. `validate` now rejects RSA keys with a modulus under 2048 bits (option `minModulusBits` to change the floor), an even or `< 3` exponent, and multi-prime keys with `oth`, which Node cannot import.
