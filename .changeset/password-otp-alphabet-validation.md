---
'@exortek/password': patch
'@exortek/otp': patch
---

`password.generate` refuses an alphabet that repeats a character (the draw was skewed) and samples whole code points instead of splitting astral characters into lone surrogates. `backupCodes` refuses alphabets containing whitespace, `-` or lower-case letters, which normalisation rewrites, so such codes could never be redeemed.
