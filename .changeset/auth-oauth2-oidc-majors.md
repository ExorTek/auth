---
'@exortek/auth': major
---

**Breaking:** `@exortek/auth` re-exports `@exortek/oauth2` and `@exortek/oidc`, and both have breaking changes in this release, so the umbrella does too. See the `@exortek/oauth2` 4.0.0 notes (`createOAuth` validates `security.clockTolerance` up front, `authorize({ params })` refuses `response_mode`) and the `@exortek/oidc` 4.0.0 notes (`createClient` refuses a bad `clockTolerance` at construction). The umbrella now requires `@exortek/oauth2` 4.x and `@exortek/oidc` 4.x: an application that also imports either 3.x line directly ends up with two copies, and `instanceof` checks fail across them.
