---
'@exortek/security': minor
---

`slowDown` store keys now carry a namespace, like the rate limiters: `sd:<namespace>:<key>:<bucket>` instead of `sd:<key>:<bucket>`. By default the namespace is derived from `delayAfter`, `window`, `delayMs`, `maxDelayMs` and `growth`, so two throttles with different settings on one store no longer count each other's requests. A new `name` option pins it.

Because the key shape changes, counters already in a shared store (Redis or custom) restart once after the upgrade. To keep the old keys, pass `name: false`.
