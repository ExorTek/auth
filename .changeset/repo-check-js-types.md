---
'@exortek/jwt': patch
'@exortek/opaque': patch
---

Type declarations only: references to types that did not exist now point at real ones, so they no longer resolve to `any`.
No runtime change.
