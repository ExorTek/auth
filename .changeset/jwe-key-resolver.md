---
'@exortek/jwe': minor
---

`decrypt` and `decryptJson` accept the same polymorphic key input as jws and jwt: an array of JWKs (matched on the token's `kid`), an array of `{ kid, key }` entries, or a `(header) => key` function, sync or async. The key is selected only after the `alg` / `enc` allowlists pass; a key that cannot be selected raises `KEY_NOT_FOUND`. A single key behaves exactly as before.
