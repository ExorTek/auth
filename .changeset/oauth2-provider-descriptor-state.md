---
'@exortek/oauth2': patch
---

`createOAuth` no longer writes per-hub state onto the provider descriptor you pass in. Sharing one descriptor between two hubs made the first hub send the second hub's `redirect_uri`. An unparsable `redirectUri` override now throws `OAuth2Error` (`INVALID_ARGUMENT`) instead of a raw `TypeError`.
