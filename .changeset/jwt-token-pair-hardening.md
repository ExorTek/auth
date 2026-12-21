---
'@exortek/jwt': minor
---

Harden `tokenPair`. `rotate` and `revoke` reject a non-string or empty refresh token with `INVALID_ARGUMENT` instead of leaking a `node:crypto` `TypeError`. `reuseWindow` above 60 seconds is refused, and `refresh.tokenSize` must be an integer of at least 16 bytes; both used to be accepted without limit. A replay inside the grace window now returns the same successor refresh token (recorded on the parent record, sealed under a key derived from the spent token) with a fresh access token, instead of minting a parallel refresh lineage that never tripped reuse detection. The "access and refresh must not share a key" guard now compares key material across every shape (string, Buffer, `KeyObject`, JWK in any member order), not just identical shapes. New `tokenPair.verifyAccess()` verifies an access token and refuses a signed refresh token (`typ: 'refresh+jwt'`).

Behaviour change: callers that passed `reuseWindow` over 60 seconds or `tokenSize` under 16 now get `INVALID_ARGUMENT`, and a grace-window replay no longer returns a different refresh token than the first rotation.
