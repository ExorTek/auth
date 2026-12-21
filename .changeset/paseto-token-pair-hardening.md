---
'@exortek/paseto': minor
---

Harden `tokenPair`, mirroring `@exortek/jwt`. `rotate` and `revoke` reject a non-string or empty refresh token with `INVALID_ARGUMENT`. `reuseWindow` above 60 seconds is refused and `refresh.tokenSize` must be an integer of at least 16 bytes. A replay inside the grace window returns the same sealed successor refresh token with a fresh access token instead of minting a parallel refresh lineage.

Behaviour change: callers that passed `reuseWindow` over 60 seconds or `tokenSize` under 16 now get `INVALID_ARGUMENT`, and a grace-window replay no longer returns a different refresh token than the first rotation.
