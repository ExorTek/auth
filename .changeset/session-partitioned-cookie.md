---
'@exortek/session': patch
---

Session and trusted-device cookies accept `cookie.partitioned: true` and emit the `Partitioned` attribute (CHIPS), including on the clearing cookie. It was silently ignored before. `partitioned` with `secure: false` throws `INVALID_ARGUMENT`.
