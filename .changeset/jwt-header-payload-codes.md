---
'@exortek/jwt': minor
---

`decode`, `decodeProtectedHeader`, `verify` and `peek` now report a header segment that isn't base64url JSON as `INVALID_HEADER` and a payload segment that isn't as `INVALID_PAYLOAD`, with the decode failure as `cause`. Before, both were `INVALID_TOKEN`. `INVALID_TOKEN` stays for a wrong segment count and a bad signature segment. If you branch on `err.code` for malformed tokens, handle the two new codes too.

`sign` now checks `crit` before signing: it must be a non-empty array of unique names, must not list `crit`, and every name must be a header member. A bad `crit` throws `INVALID_HEADER` instead of producing a token that no verifier would accept.
