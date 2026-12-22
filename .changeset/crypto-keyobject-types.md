---
"@exortek/crypto": patch
---

The published types now resolve `KeyObject` to `node:crypto`'s `KeyObject`. Before, every `KeyObject` parameter and return value (`encrypt`, `decrypt`, `thumbprint`, `sign`, the key generators and others) was typed `any`. No runtime change. TypeScript code that passed something other than a `KeyObject` to these parameters now gets a type error.
