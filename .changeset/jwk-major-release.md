---
"@exortek/jwk": major
---

Released as a major version. Changes filed as minor since 1.0.5 break existing callers: `generate('oct')` returns `{ secretJwk, privateJwk }` with no `publicJwk`, and `validate` refuses RSA keys under 2048 bits, an even or `< 3` public exponent and multi-prime keys with `oth`. Upgrade notes: https://auth.memet.dev/jwk/upgrading
