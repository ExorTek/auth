---
'@exortek/crypto': patch
---

`decryptWithPassphrase` now refuses a token that is not the exact string
`encryptWithPassphrase` produced (stray padding, whitespace or other
characters), with `INVALID_CIPHERTEXT`.
