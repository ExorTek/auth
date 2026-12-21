---
'@exortek/jws': patch
---

Internal: compact and JSON signing share one protected-header builder and payload coercion, and compact and JSON verify share one allowlist and header-shape guard. Error codes and messages are unchanged.
