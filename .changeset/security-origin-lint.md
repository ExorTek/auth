---
'@exortek/security': minor
---

CORS and `checkOrigin` regex allowlists are linted for more than a missing `$`: a one-time process warning (`EXORTEK_SECURITY_UNANCHORED_ORIGIN_START`) now fires for a pattern with no `^` (a pattern that starts with a literal `\.` is still treated as a deliberate subdomain match), and `EXORTEK_SECURITY_UNESCAPED_DOT_ORIGIN` for an unescaped `.` in a host name, so `/example\.com$/` (matches `https://evilexample.com`) and `/^https:\/\/app.example\.com$/` (matches `https://appxexample.com`) no longer pass silently.

**Behaviour change.** `cors({ credentials: true, origin: fn })` throws `INVALID_ARGUMENT` when the synchronous `origin` function accepts an origin nobody could have configured (probed once at construction), because that is reflect-any-origin with cookies. Async predicates are not probed.
