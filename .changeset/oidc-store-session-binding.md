---
'@exortek/oidc': patch
---

`createClient({ store })` can complete a callback again. `authorize` and `handleCallback` now accept `sessionBinding` and pass it to the underlying flow. Before, a store-backed callback without `session` always failed with `SESSION_MISMATCH`.
