---
'@exortek/oauth2': minor
---

`defineProvider` also accepts a function `(appOptions) => definition` for presets whose endpoints depend on a per-app value such as a tenant or API version, and an `oidc` definition may now omit `mapUser` to get the standard-claims mapping.
