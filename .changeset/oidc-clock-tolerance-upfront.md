---
'@exortek/oidc': major
---

**Breaking:** `createClient` now refuses a negative or malformed `clockTolerance` (`-5`, `'-5s'`, `'abc'`) when it builds the client. It forwards the value to the `@exortek/oauth2` hub, and `createOAuth` throws `OAuth2Error` with code `INVALID_ARGUMENT`; the error is passed through as is, not wrapped in an `OidcError`. Before, the client was created and the value failed only at the first `id_token` verification (in `handleCallback` or `refresh`), as `OAuth2Error` `ID_TOKEN_INVALID`. `0`, a number of seconds and a duration string (`'30s'`) are accepted as before. `@exortek/oidc` now requires the next major of `@exortek/oauth2` (4.x): an application that also imports `@exortek/oauth2` 3.x directly ends up with two copies, and `instanceof OAuth2Error` checks fail across them.
