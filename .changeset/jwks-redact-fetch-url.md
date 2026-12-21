---
'@exortek/jwks': patch
'@exortek/oauth2': patch
'@exortek/oidc': patch
'@exortek/password': patch
---

Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
