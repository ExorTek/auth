---
'@exortek/crypto': minor
---

`aes-256-cbc` is now authenticated (encrypt-then-MAC). The key is split with HKDF-SHA256 into an encryption key and a MAC key, and `encryptSymmetric` returns a 32-byte `tag`, an HMAC-SHA256 over the algorithm id, IV and ciphertext. `decryptSymmetric` verifies it in constant time before the cipher sees any data, so every failure is the same `DECRYPT_FAILED`. `encryptToString` / `decryptFromString` pack `iv || tag || ciphertext` as for the AEAD algorithms.

Security: the old `aes-256-cbc` had no MAC, so ciphertext was malleable (flipping an IV bit flipped the same plaintext bit) and padding errors formed a padding oracle for anyone who could submit tokens.

Behaviour change: `aes-256-cbc` ciphertext written by earlier versions no longer decrypts, because the tag is required. Migrate it with `decryptSymmetric(ct, key, { algo: 'aes-256-cbc', iv, unsafeNoAuth: true })` and re-encrypt. `unsafeNoAuth` is refused for AEAD algorithms and is never honoured by `decryptFromString`. The documented `Auth` column for CBC is now a 256-bit tag.
