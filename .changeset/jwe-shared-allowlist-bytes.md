---
'@exortek/jwe': patch
---

Internal: the compact and JSON decrypt paths share one allowlist guard, and `apu`, `apv` and `aad` go through the shared byte coercion. A wrong-typed `aad`, `apu` or `apv` still raises `INVALID_ARGUMENT`; the message now names the option.
