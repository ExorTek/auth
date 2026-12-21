---
'@exortek/oauth2': minor
'@exortek/oidc': minor
---

Fix: discovery documents are derived from the configuration instead of restating it.

`@exortek/oauth2` server metadata: `token_endpoint_auth_methods_supported` lists the methods the registered clients use (plus the dynamic-registration allowlist when registration is on; a custom registry still advertises every method), `device_authorization_endpoint` appears only when the device grant is enabled, and the document now carries `request_parameter_supported`, `claims_parameter_supported: false`, `introspection_` / `revocation_endpoint_auth_methods_supported` and `authorization_details_types_supported` (when an allowlist is configured). `server.metadataDocument()` returns the document as a plain object. **Behaviour change:** `createServer` throws `INVALID_ARGUMENT` for an OpenID Provider (`oidc.idToken`) without `jwksUri`, which OIDC Discovery makes REQUIRED; add `jwksUri`.

`@exortek/oidc`: `createProvider({ server })` extends `server.metadataDocument()` (grant types, auth methods, response modes and endpoints come from the server; `endpoints.authorization` / `token` become optional) and refuses a server with a different issuer. Without `server`, `response_modes_supported` is `['query']` (it used to advertise `fragment`, which the authorization server rejects).
