---
'@exortek/jwks': minor
---

Security: the remote resolver no longer lets an encryption-only key verify signatures. A JWK whose `use` is not `sig`, or whose `key_ops` lacks `verify`, is refused with `KID_NOT_FOUND`. **Behaviour change:** sets that relied on such a key for verification must publish it with `use: "sig"` (or no `use`).

Feature: keys without a `kid` and duplicate `kid`s are now kept. A token without `kid` must declare `alg` and is accepted only when exactly one key matches; duplicate kids are disambiguated by `alg`, and any remaining ambiguity is refused rather than guessed.
