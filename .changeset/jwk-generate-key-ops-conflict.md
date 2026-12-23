---
"@exortek/jwk": major
---

**Breaking:** `generate` and `exportJWK` refuse a `use` and `key_ops` that disagree (RFC 7517 §4.3) with `KEY_OPS_CONFLICT`, before the key is made or exported. They used to copy both members as given and return a JWK that `validate` and `importJWK` then refused with the same code. Pass `key_ops` that fit `use`: `sign` / `verify` for `sig`; `encrypt`, `decrypt`, `wrapKey`, `unwrapKey`, `deriveKey`, `deriveBits` for `enc`.
