---
'@exortek/otp': minor
---

New backup codes no longer contain `0` or `1`, so none of `0 O 1 I L U` is printed; existing codes still verify.
The default and the `crockford`, `long` and `short` presets now draw from 30 characters instead of 32 (10 characters:
about 49 bits, was 50).
