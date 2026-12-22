---
'@exortek/oauth2': patch
---

**Behaviour change:** the authorization server now refuses a request object without the header
`typ: 'oauth-authz-req+jwt'` (RFC 9101 §10.8), at `/authorize` and `/par`. Update clients that sign
request objects to set it. If a client library cannot, `security: { allowUntypedRequestObject: true }`
also accepts a missing `typ` or `JWT` (not recommended).

Client authentication (`private_key_jwt` / `client_secret_jwt`) now refuses a JWT typed as a request
object, or carrying `response_type`, `redirect_uri` or `code_challenge`. Before this, a request object
with `iss` and `sub` set to the client id, which travels through the browser, could be replayed as a
client assertion.
