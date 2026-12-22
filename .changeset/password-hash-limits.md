---
'@exortek/password': minor
---

`hash()` now rejects options that `verify()` would always refuse. Before, such a call stored a hash that failed every later login. All four algorithms throw `INVALID_ARGUMENT` when the output length (`keyLength` / `hashLength`) is outside 16 to 64 bytes, when a cost parameter is above the verify ceilings, or when scrypt's `r` or `p` is above 32.

`hash()` also accepts a new `limits` option, with the same shape as `verify()`'s. If you mint hashes heavier than the default ceilings, pass the same `limits` to `hash()` and `verify()`. Decoys for `constantTimeVerify` are minted without the ceilings, so an unknown user never gets an error where a known one gets `false`.
