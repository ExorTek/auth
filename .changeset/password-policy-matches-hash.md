---
'@exortek/password': patch
---

`policy()` measures `maxLength` in UTF-8 bytes, the unit `hash()` caps, and reports two new violations, `whitespace-only` and `control-characters`. Before, 1024 two-byte characters or a NUL byte passed the policy and `hash()` then threw.
