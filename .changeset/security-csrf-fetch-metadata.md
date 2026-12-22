---
'@exortek/security': minor
---

CSRF middleware accepts `fetchMetadata: true`. Unsafe requests with `Sec-Fetch-Site: same-origin` or `none` then pass
without a token, `cross-site` ones are refused, and all others are checked against the token as before. Off by default.
