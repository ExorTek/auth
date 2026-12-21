---
'@exortek/oidc': minor
---

Security: `provider.endSessionHandler()` no longer calls `logout.onLogout` for a request without a verified `id_token_hint`, and refuses a hint whose `nbf` is in the future.

Before, `onLogout` ran for every request to the end-session endpoint, so a host that cleared "the current session" there could be logged out by any cross-site GET. The hook now receives `hintVerified` and the request (`req`), and is skipped unless the hint verified. **Behaviour change:** hosts that relied on the hook firing without a hint must set `logout.allowUnauthenticated: true` (the hook then sees `hintVerified: false`). The hint's `nbf` was also accepted up to `idTokenHintMaxAge` ahead because the tolerance was symmetric; it now allows 60 seconds of skew.
