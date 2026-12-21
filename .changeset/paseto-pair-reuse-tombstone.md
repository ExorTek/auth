---
'@exortek/paseto': patch
---

Security: refresh-family revocation is now sticky. `tokenPair.rotate()` writes a `fam-revoked:<familyId>` tombstone before revoking a family on reuse, and checks it before and after minting the child token, so a rotation that was already in flight can no longer leave a live refresh token in a revoked family. Memory stores count the tombstone in `size()`; do not run the registry on an `lru`/`maxSize` store that can evict it.
