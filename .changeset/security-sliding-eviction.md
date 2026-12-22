---
'@exortek/security': patch
---

The memory store no longer evicts a throttled `sliding` key when `maxKeys` is reached, which let that caller through again. `sliding` now passes a `{ protect: true }` hint to the store's `decr` (or `set`) when it rejects a request; custom stores may ignore it.
