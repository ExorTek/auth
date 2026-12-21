---
'@exortek/security': minor
---

`req.csrfToken()` now returns the CSRF cookie the request already carries when its HMAC verifies, and sets no new `Set-Cookie`, so rendering a second page no longer invalidates forms open in other tabs. A missing or invalid cookie still gets a fresh token, and the cookie keeps `SameSite=Strict`.

The `'draft'` rate-limit header preset now follows draft-ietf-httpapi-ratelimit-headers-06: it sends `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset` as seconds until the window resets. Before, `RateLimit-Reset` was an epoch timestamp and no limit was sent. Clients that parsed the old epoch value from the `'draft'` preset must switch to delta-seconds. The `'legacy'` preset and custom header objects are unchanged; a custom object can opt into a limit header with `limit`.

Limiter results gain optional `limit` and `window` (seconds) fields, reported by `fixed`, `sliding`, `tokenBucket`, `leakyBucket` and `multi`.
