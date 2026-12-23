---
"@exortek/crypto": major
---

`unsignValue` returns `null` for a missing or non-string value.

- **Behaviour change:** `unsignValue(signed, secret)` returns `null` when `signed` is not a string, for example `req.cookies.sid` when the cookie is absent, or an array from a repeated query parameter. It used to throw `INVALID_ARGUMENT`, so code that matched on `null` as the documentation says answered every request without the cookie with a 500. A bad `secret` or bad `options` still throw, because they are configuration errors.
