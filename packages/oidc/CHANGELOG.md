# @exortek/oidc

## 2.1.0

### Minor Changes

- 6d7689e: Fix: discovery documents are derived from the configuration instead of restating it.
  
  `@exortek/oauth2` server metadata: `token_endpoint_auth_methods_supported` lists the methods the registered clients use (plus the dynamic-registration allowlist when registration is on; a custom registry still advertises every method), `device_authorization_endpoint` appears only when the device grant is enabled, and the document now carries `request_parameter_supported`, `claims_parameter_supported: false`, `introspection_` / `revocation_endpoint_auth_methods_supported` and `authorization_details_types_supported` (when an allowlist is configured). `server.metadataDocument()` returns the document as a plain object. **Behaviour change:** `createServer` throws `INVALID_ARGUMENT` for an OpenID Provider (`oidc.idToken`) without `jwksUri`, which OIDC Discovery makes REQUIRED; add `jwksUri`.
  
  `@exortek/oidc`: `createProvider({ server })` extends `server.metadataDocument()` (grant types, auth methods, response modes and endpoints come from the server; `endpoints.authorization` / `token` become optional) and refuses a server with a different issuer. Without `server`, `response_modes_supported` is `['query']` (it used to advertise `fragment`, which the authorization server rejects).
- d6b5e24: `oidcLoginPlugin` accepts `onError({ request, reply, error })` for failed logins, as the Express adapter already does. Without it errors still reach Fastify's error handler.
- 36b8f22: Security: `provider.endSessionHandler()` no longer calls `logout.onLogout` for a request without a verified `id_token_hint`, and refuses a hint whose `nbf` is in the future.
  
  Before, `onLogout` ran for every request to the end-session endpoint, so a host that cleared "the current session" there could be logged out by any cross-site GET. The hook now receives `hintVerified` and the request (`req`), and is skipped unless the hint verified. **Behaviour change:** hosts that relied on the hook firing without a hint must set `logout.allowUnauthenticated: true` (the hook then sees `hintVerified: false`). The hint's `nbf` was also accepted up to `idTokenHintMaxAge` ahead because the tolerance was symmetric; it now allows 60 seconds of skew.
- 9095d1b: **Behaviour change.** `idTokenHintMaxAge` now defaults to `'1d'` (was `'30d'`): an old id_token no longer works as a logout capability for a month. Raise it explicitly if your clients log out with hints older than a day.
  
  UserInfo now answers `POST` as well as `GET` (OIDC Core §5.3.1) and returns `405` with `Allow` for other methods. New `userinfo.cors` (an array of exact origins) adds `Access-Control-Allow-Origin` / `Vary: Origin` for SPA callers and routes the `OPTIONS` preflight; without it no CORS header is sent. The Express and Fastify adapters now turn a throwing handler into a generic `500 server_error` instead of an unhandled rejection. `createProvider({ server })` claims `/.well-known/openid-configuration` so the server's own adapter stops serving a second, different document.
- ca168d3: Security: seal the relying-party flow cookie.
  
  `oidcLogin` / `mountOidcLogin` / `oidcLoginPlugin` stored the flow session (`state`, PKCE verifier, `nonce`, `createdAt`) as plain base64url JSON, so the browser could rewrite it. They now require `cookie.secret` (at least 32 bytes) and HMAC-sign the cookie (`cookie.seal: 'jwe'` also encrypts it), default the name to `__Host-oidc_flow` when `cookie.secure` is on and `cookie.path` is `/`, and expire the cookie on every callback outcome, including failure. **Behaviour change:** calls without `cookie.secret` throw; pass one, and `cookie.name: 'oidc_flow'` to keep the old name.

### Patch Changes

- 9e107ff: Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
- 9e1216d: Discovery documents are now checked before use. oauth2 rejects a discovered authorization, token, userinfo, jwks or revocation endpoint that is not https (http stays allowed for loopback hosts). oidc applies the same check to the endpoints in the OP metadata and expires its per-issuer cache after 24 hours (`ttl` option). Registered private-use redirect schemes must now be a reverse domain name such as `com.example.app`, and script-style roots (`javascript`, `data`, `vbscript`, `file`, `blob`, `about`) are refused.
- 1938f66: The Express login adapter now appends its flow cookie instead of replacing the `Set-Cookie` header, so cookies set earlier in the middleware chain are no longer dropped.
- 653ebe9: `createClient({ store })` can complete a callback again. `authorize` and `handleCallback` now accept `sessionBinding` and pass it to the underlying flow. Before, a store-backed callback without `session` always failed with `SESSION_MISMATCH`.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- ca3e7e9: Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
- Updated dependencies [698d3b7]
- Updated dependencies [b26cc2c]
- Updated dependencies [7b9a9d4]
- Updated dependencies [92f0698]
- Updated dependencies [c1d51cd]
- Updated dependencies [0c489bc]
- Updated dependencies [967b4a4]
- Updated dependencies [74edc61]
- Updated dependencies [74edc61]
- Updated dependencies [9e107ff]
- Updated dependencies [4ff4d2d]
- Updated dependencies [9e107ff]
- Updated dependencies [c14ef33]
- Updated dependencies [8e7a8b9]
- Updated dependencies [74edc61]
- Updated dependencies [fc890f0]
- Updated dependencies [595f607]
- Updated dependencies [4ff4d2d]
- Updated dependencies [1b40b26]
- Updated dependencies [6016d60]
- Updated dependencies [ccbf6a9]
- Updated dependencies [35cf990]
- Updated dependencies [6e6177f]
- Updated dependencies [2e630f1]
- Updated dependencies [93c1544]
- Updated dependencies [2fadbbf]
- Updated dependencies [be36ca8]
- Updated dependencies [984e14f]
- Updated dependencies [91114b4]
- Updated dependencies [d477d23]
- Updated dependencies [9e1216d]
- Updated dependencies [1938f66]
- Updated dependencies [d486aeb]
- Updated dependencies [8b06e8c]
- Updated dependencies [5c9c185]
- Updated dependencies [1b4c418]
- Updated dependencies [979b7f9]
- Updated dependencies [6d7689e]
- Updated dependencies [7e2cfd9]
- Updated dependencies [9095d1b]
- Updated dependencies [74edc61]
- Updated dependencies [898680c]
- Updated dependencies [36b8f22]
- Updated dependencies [1b4c418]
- Updated dependencies [f04ac7e]
- Updated dependencies [a3cac73]
- Updated dependencies [15fa25b]
- Updated dependencies [a3cac73]
- Updated dependencies [2e630f1]
- Updated dependencies [979b7f9]
- Updated dependencies [373cb75]
- Updated dependencies [81a9290]
- Updated dependencies [984e14f]
- Updated dependencies [2fd87a4]
- Updated dependencies [98a76e3]
- Updated dependencies [979b7f9]
- Updated dependencies [36b8f22]
- Updated dependencies [6885779]
- Updated dependencies [6d7689e]
- Updated dependencies [ca168d3]
- Updated dependencies [96602d5]
- Updated dependencies [80350ab]
- Updated dependencies [ca3e7e9]
- Updated dependencies [1f6fbbb]
- Updated dependencies [3bd8662]
- Updated dependencies [d486aeb]
- Updated dependencies [d486aeb]
- Updated dependencies [3c663f7]
  - @exortek/jwt@2.1.0
  - @exortek/jwks@1.2.0
  - @exortek/oauth2@3.0.0

## 2.0.0

### Major Changes

- b54218e: OpenID Provider and relying-party hardening.
  
  - `endSessionHandler` verifies `id_token_hint` against the OP's published JWKS (or signing key) before using its `sub`; previously an unsigned hint could name any user and force their logout. Expired hints are accepted for `logout.idTokenHintMaxAge` (default `'30d'`). A `client_id` parameter must match the hint's audience, `onLogout` also receives `clientId`, and `postLogoutRedirectUris` may be a `{ [clientId]: uris }` map.
  - `handleCallback` enforces requested `max_age` (`auth_time`) and `acr_values` (`acr`), throwing the new `AUTHENTICATION_REQUIREMENTS_NOT_MET` (401). `createClient` accepts `maxAge` / `acrValues` defaults that are sent and enforced on every flow.
  - The UserInfo endpoint only reads the access token from the `Authorization` header (no `access_token` query parameter).
  - `session.cookieName` must be an RFC 6265 token and is regex-escaped in the check-session iframe.
  
  **Migration**
  
  - Publish the OP's verification keys via `jwks` (or keep the signing key), and handle `onLogout` calls with `sub: undefined` for unverifiable hints.
  - Send UserInfo requests with `Authorization: Bearer`.
  - If you pass `maxAge` / `acrValues` to `authorize()` per call, pass the same values to `handleCallback()` (or set them on `createClient`).

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - Remote metadata fetches (JWKS, OAuth token / userinfo / discovery, OIDC end-session discovery) now keep one timeout over the request **and** the response body. Before, the timer stopped once the headers arrived, so an endpoint that stalled the body held the caller indefinitely.
  - Response bodies are size-capped while they stream rather than after they are fully buffered. OIDC end-session discovery is capped at 1 MB and its per-issuer cache keeps at most 100 issuers.
  - jwks: transport failures other than a timeout (DNS, connection reset) now surface as `FETCH_FAILED` instead of a raw `TypeError`.
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [b54218e]
- Updated dependencies [9953042]
- Updated dependencies [9953042]
  - @exortek/jwks@1.1.2
  - @exortek/jwt@2.0.0
  - @exortek/oauth2@2.0.0

## 1.0.0

### Major Changes

- 9ee723a: Initial release of `@exortek/oidc` — OpenID Connect Core 1.0 on top of `@exortek/oauth2`.
  
  - **Relying party** (`@exortek/oidc/client`) — a discovery-first `createClient` that enforces the `openid` scope and reuses oauth2's verified authorization-code flow: `authorize()` (with OIDC auth-request params), `handleCallback()` returning `{ idToken, claims, userinfo }` with the id_token verified end to end (`iss`/`aud`/`nonce`/`exp`, `azp`, `at_hash`), plus `endSessionUrl()` (RP-Initiated Logout 1.0), `refresh` and `revoke`.
  - **OpenID Provider** (`@exortek/oidc/provider`) — add-ons to mount beside an `@exortek/oauth2/server` authorization server: `discoveryHandler` (a full `/.well-known/openid-configuration`), `userinfoHandler` (OIDC Core §5.3 with scope→claims release and a `claims.userinfo` policy), `jwksHandler`, `endSessionHandler` (validates `post_logout_redirect_uri`), `checkSessionHandler` + `sessionState()` (Session Management 1.0), and an `idTokenSigner` reusing oauth2's `createIdTokenSigner`.
  - **Framework adapters** — `@exortek/oidc/client/express`, `/client/fastify`, `/provider/express`, `/provider/fastify`, with `express` / `fastify` as optional peers.
  
  Server-only, built on `node:crypto`; runtime deps are `@exortek/oauth2`, `@exortek/jwt`, `@exortek/jwks`.
