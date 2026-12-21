---
'@exortek/oauth2': minor
---

`server.device.getByUserCode`, `approve` and `deny` accept an optional `{ key }` (caller IP or session) and now count failed `user_code` lookups per key. After 5 failures in 15 minutes (`device.attemptLimit: { max, window }`, or `false` to disable) every call for that key throws `OAuth2Error` with the new code `RATE_LIMITED` (HTTP 429), even for a correct code. A successful lookup does not reset the count. Calls without a `key` are not limited. A shared counter can be supplied as `stores.attempts` (`incr`, `peek`).
