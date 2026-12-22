---
'@exortek/oauth2': minor
---

Authorization server: signed request objects can now be required (RFC 9101 §10.5).

- `security.requireSignedRequestObject` (server-wide) and `requireSignedRequestObject` (per client), both default `false`. A client cannot relax a server-wide `true`.
- When required, `/authorize` accepts only a signed `request`, or a `request_uri` for a request pushed to `/par` as a signed request object, and `/par` requires `request`. Anything else is `invalid_request`.
- Metadata includes `require_signed_request_object: true` when the server-wide setting is on.
- Dynamic registration accepts `require_signed_request_object`.
- Passing `requireSignedRequestObject` at the top level of the `createServer` config is refused, since it belongs under `security`.
