---
'@exortek/oauth2': patch
---

The Redis refresh store's `rotate` now resolves `false` for a token that has no record, as the in-memory store does, instead of persisting a successor for it.
