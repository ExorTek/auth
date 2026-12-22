---
'@exortek/crypto': patch
---

`seal` / `unseal` now cache the derived key for Buffer and Uint8Array secrets
too, not only strings, so they no longer re-run HKDF on every call. The cache
is keyed by a hash of the secret's contents and holds at most 8 keys.
