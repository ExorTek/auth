---
'@exortek/otp': minor
---

`provisioningUri` (and `enroll`, which calls it) now throws `INVALID_ARGUMENT` for input that produced a QR code that enrols but never verifies or that spoofs an issuer: a `:` in `label` or `issuer`, a `secret` that is not base32 (so `enroll` with a non-base32 `secretOptions.encoding` now throws), `digits` outside 6-10, `period` outside 1-3600 and a negative `counter`. The `issuer` query parameter now encodes spaces as `%20` instead of `+`, which some authenticator apps displayed literally.
