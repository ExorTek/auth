---
"@exortek/security": patch
---

The published type declarations are now checked against the JavaScript sources. Several parameters that were typed `any` (the Express middleware factories, `memoryStore` options and methods, internal stores) now carry their real types, so TypeScript users may see errors where they passed a wrong shape. Runtime behaviour is unchanged.
