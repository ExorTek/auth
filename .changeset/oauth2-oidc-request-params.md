---
'@exortek/oauth2': minor
---

`authenticateUser` now also receives the OIDC `ui_locales`, `claims_locales`, `display` and `claims` request parameters (`uiLocales`, `claimsLocales`, `display`, `claims`). `claims` is parsed from JSON and handed over as is; the server does not act on it. An unknown `display` value or a `claims` value that is not a JSON object is rejected with `invalid_request`. Plain OAuth requests without the `openid` scope are unchanged.
