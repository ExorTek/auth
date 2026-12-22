---
'@exortek/password': minor
---

**Behaviour change:** `generate()` now rejects a `length` below 8 with `INVALID_ARGUMENT`. Calls such as `generate({ length: 6 })` used to succeed and now throw. If you really need a shorter string, pass `allowShort: true`, which allows lengths down to 1.
