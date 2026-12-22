---
'@exortek/jwt': patch
'@exortek/paseto': patch
---

Refresh-token reuse detection now revokes the family even when the store cannot take the family tombstone, for example because it is full. Before, the failed write stopped the revocation and the family stayed usable.
