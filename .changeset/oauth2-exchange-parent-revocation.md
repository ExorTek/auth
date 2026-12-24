---
'@exortek/oauth2': minor
---

Token exchange now records the subject token's `jti` as `pjti` when the subject token has no family (`fid`), so revoking a familyless parent token (such as a `client_credentials` token) also deactivates its derived token at `/introspect` and further exchanges.
