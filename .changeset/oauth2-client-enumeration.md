---
'@exortek/oauth2': patch
---

Authenticating with an unknown `client_id` now returns the same `invalid_client` / `invalid client credentials` response as a wrong secret, so `/token`, `/par`, `/introspect` and `/revoke` no longer reveal which client ids exist.
