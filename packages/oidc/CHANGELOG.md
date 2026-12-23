# @exortek/oidc

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/oidc/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**
  
  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 0965358: **Breaking for clients that sent a DPoP-bound access token to UserInfo as a Bearer token: such a request is now refused.**
  
  UserInfo read only the `Bearer` scheme and passed the resolver nothing but the token string, so a DPoP-bound access token was answered without any proof, and a client that sent `DPoP <token>` with a proof (RFC 9449 §7.1) was refused.
  
  UserInfo now accepts the `Bearer` and `DPoP` schemes. When the resolver returns `cnf.jkt`, or the token is a JWT that carries one, the token is answered only with the `DPoP` scheme and a valid proof by that key for the UserInfo URL (method, URL, `ath`, replay); otherwise it gets a 401 with a `DPoP` challenge. The `DPoP` scheme with a token that is not DPoP-bound is refused. The resolver receives `{ scheme, req }` as a second argument and should return the token's `cnf`. `userinfo.dpop` takes an optional `replayStore` to share the proof replay check across nodes, and `algs`. CORS preflights allow the `DPoP` header.
- ddaea18: **Breaking:** `@exortek/oidc/provider/fastify` no longer exports `adapt`; it was an internal helper of the plugin.
  
  Register `oidcProviderPlugin` (with `basePath` if needed) instead of adapting handlers yourself. For a single custom route, call the handler directly: `const out = await provider.userinfoHandler()({ method: request.method, url: request.url, headers: request.headers, query: request.query, body: request.body })`, then `reply.status(out.status).headers(out.headers).send(out.body)`.
- aad8d70: `@exortek/oidc/client`: `handleCallback` now returns the UserInfo response itself as `userinfo`. It used to return the
  `id_token` claims with UserInfo merged over them, so `userinfo` also carried `iss`, `aud`, `exp` and `nonce`. The merged
  set is still on `user.raw`, and the `id_token` payload on `claims`. `userinfo` is `undefined` when the provider has no
  UserInfo endpoint.
  
  `@exortek/oauth2`: the callback result also carries `idTokenClaims` and `userinfo`.
- 6d7689e: Fix: discovery documents are derived from the configuration instead of restating it.
  
  `@exortek/oauth2` server metadata: `token_endpoint_auth_methods_supported` lists the methods the registered clients use (plus the dynamic-registration allowlist when registration is on; a custom registry still advertises every method), `device_authorization_endpoint` appears only when the device grant is enabled, and the document now carries `request_parameter_supported`, `claims_parameter_supported: false`, `introspection_` / `revocation_endpoint_auth_methods_supported` and `authorization_details_types_supported` (when an allowlist is configured). `server.metadataDocument()` returns the document as a plain object. **Behaviour change:** `createServer` throws `INVALID_ARGUMENT` for an OpenID Provider (`oidc.idToken`) without `jwksUri`, which OIDC Discovery makes REQUIRED; add `jwksUri`.
  
  `@exortek/oidc`: `createProvider({ server })` extends `server.metadataDocument()` (grant types, auth methods, response modes and endpoints come from the server; `endpoints.authorization` / `token` become optional) and refuses a server with a different issuer. Without `server`, `response_modes_supported` is `['query']` (it used to advertise `fragment`, which the authorization server rejects).
- 36b8f22: Security: `provider.endSessionHandler()` no longer calls `logout.onLogout` for a request without a verified `id_token_hint`, and refuses a hint whose `nbf` is in the future.
  
  Before, `onLogout` ran for every request to the end-session endpoint, so a host that cleared "the current session" there could be logged out by any cross-site GET. The hook now receives `hintVerified` and the request (`req`), and is skipped unless the hint verified. **Behaviour change:** hosts that relied on the hook firing without a hint must set `logout.allowUnauthenticated: true` (the hook then sees `hintVerified: false`). The hint's `nbf` was also accepted up to `idTokenHintMaxAge` ahead because the tolerance was symmetric; it now allows 60 seconds of skew.
- 9095d1b: **Behaviour change.** `idTokenHintMaxAge` now defaults to `'1d'` (was `'30d'`): an old id_token no longer works as a logout capability for a month. Raise it explicitly if your clients log out with hints older than a day.
  
  UserInfo now answers `POST` as well as `GET` (OIDC Core §5.3.1) and returns `405` with `Allow` for other methods. New `userinfo.cors` (an array of exact origins) adds `Access-Control-Allow-Origin` / `Vary: Origin` for SPA callers and routes the `OPTIONS` preflight; without it no CORS header is sent. The Express and Fastify adapters now turn a throwing handler into a generic `500 server_error` instead of an unhandled rejection. `createProvider({ server })` claims `/.well-known/openid-configuration` so the server's own adapter stops serving a second, different document.
- ca168d3: Security: seal the relying-party flow cookie.
  
  `oidcLogin` / `mountOidcLogin` / `oidcLoginPlugin` stored the flow session (`state`, PKCE verifier, `nonce`, `createdAt`) as plain base64url JSON, so the browser could rewrite it. They now require `cookie.secret` (at least 32 bytes) and HMAC-sign the cookie (`cookie.seal: 'jwe'` also encrypts it), default the name to `__Host-oidc_flow` when `cookie.secure` is on and `cookie.path` is `/`, and expire the cookie on every callback outcome, including failure. **Behaviour change:** calls without `cookie.secret` throw; pass one, and `cookie.name: 'oidc_flow'` to keep the old name.

### Minor Changes

- 124a0b3: The adapters now mount `/authorize` and `/end_session` for a form-encoded `POST` as well as `GET` (RFC 6749 §3.1, OIDC
  Core §3.1.2.1, RP-Initiated Logout §2). `POST` needs a form body parser: `express.urlencoded()` on Express,
  `@fastify/formbody` on Fastify.
  
  If your app registers its own `POST` route on either path next to `mountOAuth2Server`, `oauth2ServerPlugin`,
  `mountOidcProvider` or `oidcProviderPlugin`, the two now collide: move yours to another path.
- d6b5e24: `oidcLoginPlugin` accepts `onError({ request, reply, error })` for failed logins, as the Express adapter already does. Without it errors still reach Fastify's error handler.

### Patch Changes

- 50001e9: Fastify: the authorization server routes (`oauth2ServerPlugin`, `oauth2Handlers`) and the OpenID Provider routes (`oidcProviderPlugin`) now return the reply they send. Without it, an `onSend` hook that awaits I/O made Fastify send each response a second time: the client got the first one, but every request logged a 500 "Cannot write headers after they are sent" and a "Reply was already sent" warning, and the `onSend` and `onError` hooks ran twice.
- a9280c8: Docs: the README login-adapter sample passes the required `cookie.secret`. Without it `mountOidcLogin` and `oidcLoginPlugin` refuse to start (`cookie.secret (>= 32 bytes)`), and the sample's `onSuccess` used a `req` it did not receive. It now takes `({ req, res, claims })`, and the README says the secret is required and that `seal: 'jwe'` also encrypts the flow cookie.
- dfd63d1: The Express login handlers await an async `onSuccess`. Its rejection now reaches `onError`, as in the Fastify plugin, instead of the app's error handler on Express 5 or an unhandled rejection that ended the process on Express 4. An error that still escapes, such as one thrown by an async `onError`, goes to `next(err)`, and the flow cookie is not re-expired once `onSuccess` has sent the response.
- 1faa714: UserInfo no longer answers 500 for an access token granted a scope named after an `Object.prototype` member, such as `toString`, `constructor` or `__proto__`. Such scopes release no claims, and the claims of the other granted scopes are returned as usual.
- 02f63c9: Fix the published type of `createClient`'s `jwksOptions`: it pointed at a type that `@exortek/jwks` does not export from its root, so it did not resolve. It now refers to `RemoteJWKSOptions` from `@exortek/jwks/remote`. No runtime change.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- bda8a84: `@exortek/oauth2` exports `discover(issuer, { ttl, timeout, fetchImpl })`. Its cache now holds at most 100 issuers.
  
  `@exortek/oidc/client` uses it for `endSessionUrl` instead of fetching the discovery document a second time. The
  document must now also carry `authorization_endpoint` and `token_endpoint`, as the login flow already requires.
- 0d384b5: `@exortek/oauth2` exports `mapStandardClaims`, the `mapUser` for providers that return the registered OIDC claims.
  `@exortek/oidc/client` uses it instead of its own copy.
- 9e107ff: Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
- 9e1216d: Discovery documents are now checked before use. oauth2 rejects a discovered authorization, token, userinfo, jwks or revocation endpoint that is not https (http stays allowed for loopback hosts). oidc applies the same check to the endpoints in the OP metadata and expires its per-issuer cache after 24 hours (`ttl` option). Registered private-use redirect schemes must now be a reverse domain name such as `com.example.app`, and script-style roots (`javascript`, `data`, `vbscript`, `file`, `blob`, `about`) are refused.
- 1938f66: The Express login adapter now appends its flow cookie instead of replacing the `Set-Cookie` header, so cookies set earlier in the middleware chain are no longer dropped.
- 653ebe9: `createClient({ store })` can complete a callback again. `authorize` and `handleCallback` now accept `sessionBinding` and pass it to the underlying flow. Before, a store-backed callback without `session` always failed with `SESSION_MISMATCH`.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- ca3e7e9: Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
- Updated dependencies
  - @exortek/jwks@2.0.0
  - @exortek/jwt@3.0.0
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
