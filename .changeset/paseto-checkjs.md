---
"@exortek/paseto": patch
---

Type declarations are more precise. The published `.d.ts` files now import `KeyObject` from `node:crypto`, so `keys.secret` and `keys.public` are typed instead of referring to an unresolved name. No runtime change.
