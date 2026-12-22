---
'@exortek/security': patch
---

`slowDown` now reports `reset` as the end of the current window, when the count actually restarts, instead of the store entry's expiry, which could be up to a full window later.
