---
'@exortek/oauth2': minor
---

Security: the authorization server refuses `authorization_details` unless `authorizationDetailsTypes` is configured, and caps it at 8 KB.

Without an allowlist every `type` used to pass and the client-supplied objects were copied into the signed access token, so a client could self-assert any grant (for example a `payment_initiation`). **Behaviour change:** servers that accepted RAR without an allowlist now answer `invalid_authorization_details`. List the types you support, or set `authorizationDetailsTypes: '*'` to keep the old accept-all behaviour.
