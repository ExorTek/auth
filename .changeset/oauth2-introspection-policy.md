---
'@exortek/oauth2': minor
---

Added a per-client `introspection` policy (`'own' | 'audience' | 'any'`, default `'own'`) to `defineClient` / client configs so resource servers can introspect access tokens issued for their audience (or any access token) without exposing other clients' refresh tokens. Deprecated the server-wide `introspection.allowCrossClient` switch in favour of the per-client option.
