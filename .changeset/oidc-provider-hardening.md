---
"@exortek/oidc": major
---

Make the OpenID Provider describe the server it runs on, and harden RP-initiated logout and the published keys.

This release requires the new major of `@exortek/oauth2`. An application that also imports `@exortek/oauth2` directly must upgrade it too, or it ends up with two copies and `instanceof` checks fail across them.

**Breaking changes**

- **Breaking:** `createProvider({ server })` throws when the server issues no id_token (no `oidc.idToken`) or signs with an algorithm other than `signing.alg`. With `signing` left out the provider reuses the server's signer, and `jwks` is then required. Over a server, `scopes_supported`, `claims_supported` and `subject_types_supported` come from the server's document unless configured.
- **Breaking:** without `server`, `grantTypes` and `authMethods` are required; discovery used to print fixed lists whatever the server accepted.
- **Breaking:** `jwks` must hold public keys only. A key with `d`, `p`, `q`, `dp`, `dq`, `qi`, `oth` or `k`, or with `kty: "oct"`, throws instead of being published at `jwks_uri`.
- **Breaking:** an `id_token_hint` counts only when it looks like an id_token: `typ` absent or `JWT`, a `sub`, no `client_id` or `scope`. An access token signed with the same key no longer triggers `onLogout` or unlocks a client's post-logout redirect URIs.
- **Breaking:** a throwing `logout.onLogout` makes the end-session endpoint answer `500 server_error` instead of redirecting as if the session had ended. `post_logout_redirect_uri` is checked before the hook runs. A hook that returns `{ response }` has that response sent; the hook receives `sid`.
- **Behaviour change:** for an issuer with a path, the discovery document is served at `/<path>/.well-known/openid-configuration` (OIDC Discovery §4).
- **Behaviour change:** a UserInfo request without a token is challenged with a bare `WWW-Authenticate: Bearer` (RFC 6750 §3.1), and CORS responses expose `WWW-Authenticate`.

**Fixes**

- The provider's discovery document is served whether the oauth2 server or the provider is mounted first; the provider adapters skip their discovery route when the server already serves it.
