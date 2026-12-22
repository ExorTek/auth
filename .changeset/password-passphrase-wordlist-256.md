---
'@exortek/password': patch
---

The built-in passphrase word list had 255 words instead of 256. It now has 256, so each word carries the full 8 bits
and the default 8-word phrase 64 bits.
