---
'@exortek/jwe': patch
---

`crit` validation now runs through the same shared checks as jws and jwt instead of a local copy. Behaviour is unchanged for valid input; an empty-string name in `crit` is now refused with `INVALID_HEADER`.
