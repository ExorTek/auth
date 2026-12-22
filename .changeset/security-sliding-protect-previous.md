---
'@exortek/security': patch
---

Sliding rate limit: the memory store no longer evicts the previous-window bucket of a throttled key, which let the caller through early under key pressure. `sliding` now names that bucket in a `protectKey` hint on its rollback; custom stores that evict keys may honour it.
