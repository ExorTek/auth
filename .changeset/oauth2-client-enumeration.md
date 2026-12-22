---
'@exortek/oauth2': patch
---

`/token`, `/par`, `/introspect`, `/revoke` and `/device_authorization` no longer reveal which client ids exist or how they are registered. An unknown `client_id`, a wrong secret, a wrong authentication method, a bad assertion or certificate, and a public client calling `/introspect` now all return the same `invalid_client` / `invalid client credentials` response. A request object naming an unknown client now returns `invalid_request` / `request object signature is invalid`, the same as a bad signature.

`error_description` texts change: the method-specific messages (`client must authenticate with …`, `public client must not present a client_secret`, `client keys could not be resolved` and similar) are no longer sent. The precise reason is kept on `ServerError.detail`, which is never written to a response. Failures after a client assertion's signature has verified (`exp`, `jti`) keep their specific messages.
