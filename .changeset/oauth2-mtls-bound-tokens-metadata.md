---
'@exortek/oauth2': minor
---

Authorization server metadata now includes `tls_client_certificate_bound_access_tokens: true` (RFC 8705 §3.3) when the server offers `tls_client_auth` or `self_signed_tls_client_auth`. Tokens were already certificate-bound; only the advertisement is new.
