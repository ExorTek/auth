---
'@exortek/security': minor
---

Rate-limit middleware accepts `headers: 'draft-8'`, which sends the `RateLimit` and `RateLimit-Policy` structured fields
of draft-ietf-httpapi-ratelimit-headers-08. The default headers are unchanged.

New `rateLimit.presets.login({ store })`: a sliding-window limiter for password and one-time-code endpoints, 5 attempts
per 15 minutes; `requests`, `window` and `name` can be overridden.
