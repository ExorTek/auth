---
'@exortek/security': patch
---

The CSRF cookie accepts `cookieOptions.partitioned: true` (CHIPS). The Express adapter silently dropped it before. `partitioned` with `secure: false` now throws `INVALID_ARGUMENT` at boot.
