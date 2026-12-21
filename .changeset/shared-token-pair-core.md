---
'@exortek/jwt': patch
'@exortek/paseto': patch
---

Refresh-token rotation, reuse detection and the grace-window replay now run on one shared implementation instead of two copies. Behaviour, error codes and stored records are unchanged.
