---
'@exortek/magic-link': patch
---

The Redis store's `revokeByEmail` now works when destructured from the store object. Before, it threw a `TypeError`.
