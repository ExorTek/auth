---
'@exortek/oauth2': major
---

**Breaking:** `createOAuth` now validates `security.clockTolerance` when it builds the hub. A negative or malformed value (`-5`, `'-5s'`, `'abc'`, `NaN`, a non-string non-number) throws `OAuth2Error` `INVALID_ARGUMENT` from `createOAuth`. Before, the hub was created and the value failed only at the first `id_token` verification (in `callback` or `refresh`), surfacing as `ID_TOKEN_INVALID`; a hub that never verified an `id_token` (an OAuth 2.0-only provider) never failed at all. `0`, a number of seconds and a duration string (`'30s'`) are accepted as before. `@exortek/oidc` `createClient` forwards its `clockTolerance` to the hub, so it now refuses the same values at construction.
