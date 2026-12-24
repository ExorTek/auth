---
'@exortek/oauth2': minor
---

A flow-session `store` can now implement an optional atomic `consume(key)` (read-and-delete), which `callback` uses so two concurrent callbacks with the same `state` cannot both redeem one session.
