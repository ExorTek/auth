---
'@exortek/ua': minor
---

The `browser`, `os`, `device`, `engine` and `cpu` sections of a `parse()` result are now frozen. `parse()` returns one cached object per UA, so a caller that assigned to `result.browser.name` changed what every later request with that UA saw. Assigning to a section now throws a `TypeError` in strict mode (ES modules) and is ignored otherwise. Copy a section with `{ ...result.browser }` before changing it.
