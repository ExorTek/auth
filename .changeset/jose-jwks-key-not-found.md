---
'@exortek/jwks': major
'@exortek/auth': major
---

A missing key now reports `KEY_NOT_FOUND`, the code `@exortek/jws`, `jwt` and
`jwe` already use, instead of `KID_NOT_FOUND`.

Migration: code that compares against `ErrorCode.KID_NOT_FOUND` keeps working
(it is now a deprecated alias). Code that compares against the string
`'KID_NOT_FOUND'` must use `'KEY_NOT_FOUND'`.
