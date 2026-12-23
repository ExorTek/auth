---
"@exortek/session": patch
---

`customStore` now passes the optional `setUserCutoff` and `getUserCutoff` methods through. It used to drop them, so a manager on a custom store had no per-user cut-off: a session a `rotate()` in flight stored after `revokeAllForUser` listed the user's sessions survived the revocation, and an impersonation session outlived the revoked admin who started it.
