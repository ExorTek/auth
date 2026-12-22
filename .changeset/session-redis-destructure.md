---
'@exortek/session': patch
---

The Redis store's `countActive` now works when destructured from the store object. Before, it threw a `TypeError`.
