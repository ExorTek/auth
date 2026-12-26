# @exortek/oauth2

## 4.0.0

First release of the 4.x line. Upgrade notes: https://auth.memet.dev/oauth2/upgrading

### Major Changes

- 7eccb62: **Breaking:** `createOAuth` now validates `security.clockTolerance` when it builds the hub. A negative or malformed value (`-5`, `'-5s'`, `'abc'`, `NaN`, a non-string non-number) throws `OAuth2Error` `INVALID_ARGUMENT` from `createOAuth`. Before, the hub was created and the value failed only at the first `id_token` verification (in `callback` or `refresh`), surfacing as `ID_TOKEN_INVALID`; a hub that never verified an `id_token` (an OAuth 2.0-only provider) never failed at all. `0`, a number of seconds and a duration string (`'30s'`) are accepted as before. `@exortek/oidc` `createClient` forwards its `clockTolerance` to the hub, so it now refuses the same values at construction.
- 7eccb62: **Breaking:** `authorize({ params })` now refuses `response_mode` with `INVALID_ARGUMENT`, like the other flow-managed parameters. The response mode comes from the provider preset only, so `oauth.callbackMethod(name)` always matches the request that was sent: a caller-supplied `response_mode: 'form_post'` used to make the provider answer by POST while `callbackMethod` still reported `'GET'` (and overriding Apple's `form_post` did the reverse). `fragment` and `jwt` never reached a working callback, because the relying party reads neither. To use `form_post` with a custom provider, set `authorizationParams: { response_mode: 'form_post' }` in `defineProvider`. The login middleware never forwarded `params`, so it is not affected.

### Minor Changes

- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.
- 7256529: Add an opt-in `registration.clientTtl` option to `createServer` so dynamically registered clients return `client_secret_expires_at` and are rejected and evicted once expired.
- 8a6d474: Token exchange now records the subject token's `jti` as `pjti` when the subject token has no family (`fid`), so revoking a familyless parent token (such as a `client_credentials` token) also deactivates its derived token at `/introspect` and further exchanges.
- d0d3942: Add opt-in `cookie.perFlow` to the RP login middleware so concurrent cookie-mode logins use `<name>.<state-prefix>` cookies and no longer overwrite each other across tabs, clearing each flow's own cookie on success and failure. Also add an opt-in `usedStates` store option to reject replayed callbacks with `STATE_MISMATCH` for `security.maxAuthAge` even if a cookie-clearing header is lost.
- a7db78e: A flow-session `store` can now implement an optional atomic `consume(key)` (read-and-delete), which `callback` uses so two concurrent callbacks with the same `state` cannot both redeem one session.
- cef24b3: Added a per-client `introspection` policy (`'own' | 'audience' | 'any'`, default `'own'`) to `defineClient` / client configs so resource servers can introspect access tokens issued for their audience (or any access token) without exposing other clients' refresh tokens. Deprecated the server-wide `introspection.allowCrossClient` switch in favour of the per-client option.
- 92a8550: `createServer` now accepts `security.resolveJwksHost` (default `false`): when enabled, client `jwks_uri` fetches resolve all DNS addresses beforehand, refuse the fetch if any address is private, loopback, or link-local, and pin the HTTPS connection to a checked address while preserving TLS hostname verification. Requires the new `@exortek/jwks` minor that adds the `fetch` option to `createRemoteJWKS`.
- c1f13d7: The Twitter / X and Twitch presets declare their documented token revocation endpoints, so `oauth.revoke()` now works for them.
- e794d92: Add an optional `userAgent` option to the GitHub and Reddit presets to set the `User-Agent` sent to the provider API.
- 804eab5: A revocation store may implement an optional `isAnyRevoked(keys)`; the authorization server uses it to check an access token's `jti`, family and parent in one call, and the Redis revocation store implements it with a single `MGET`. Stores without it keep working through `isRevoked`.
- 6e560ca: Accept RFC 9068 media-type forms of `at+jwt` (such as `application/at+jwt`) during JWT access-token introspection by delegating `typ` validation to `@exortek/jwt`. Export opt-in RFC 6749 JSON error and not-found handlers from `@exortek/oauth2/server/express` and `@exortek/oauth2/server/fastify` for framework-level 400, 404, 413, 415, and 500 responses.

### Patch Changes

- e794d92: Fix the Apple preset caching a failed client-secret signing, which made every later login fail until restart; the next call now retries.
- 414b29a: A custom client store no longer has each record fully re-validated on every lookup: the validated client is cached per `clientId` and reused while the record is unchanged.
- 27ff432: Reduce per-request and sweep hot-path overhead: read mTLS peer certificates lazily via `getPeerX509Certificate()`, build the `metadataDocument()` once and hand each caller a copy, and sweep in-memory bounded maps incrementally.
- Updated dependencies [dc02f88]
- Updated dependencies [9373a2f]
- Updated dependencies [92a8550]
- Updated dependencies [27ff432]
  - @exortek/jwt@3.1.0
  - @exortek/paseto@3.1.0
  - @exortek/jwe@3.1.0
  - @exortek/jwks@2.1.0

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/oauth2/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- dfd63d1: **Breaking for callers that relied on the old fail-open behaviour: a login the provider did not actually confirm is now refused.**

  - A token response that carries an `error` member, or has no non-empty `access_token`, is refused with `TOKEN_EXCHANGE_FAILED`, whatever its HTTP status. GitHub answers a bad, expired or replayed code with `200` and an `error`; that answer used to complete the login. The error code is quoted in the message only when it is a plain RFC 6749 code, and no token is copied into `details`.
  - A provider answer without a usable user id is refused with the new `ErrorCode.INVALID_SUBJECT` (status `502`). The github, discord, facebook, reddit and twitter presets used to turn a missing, null, object or boolean id into the subject `"undefined"`, `"null"`, `"[object Object]"` or `"false"` and log the visitor in; all such visitors shared one subject. A numeric id (GitHub) still becomes its decimal string. The check runs for every provider, custom ones included: a `mapUser` must return `sub` as a non-empty string. A missing subject used to be reported as `SUB_MISMATCH`; that code now only means the UserInfo subject differs from the id_token subject.
  - Store mode (web mode without a cookie secret): the browser binding is checked before the callback's provider `error` is read and before the stored flow is consumed. A callback link carrying someone else's `state` is refused with `SESSION_MISMATCH`, cannot put its own text into the error, and no longer burns the flow it names.
  - A callback refused with `STATE_MISMATCH`, `SESSION_MISMATCH` or `CONTEXT_MISMATCH`, or one without `state`, no longer expires the flow or binding cookie, so such a link cannot cancel the login the browser has in progress.
  - Express login handlers await an async `onSuccess`: its rejection now reaches `onError` (as on Fastify) instead of the app's error handler on Express 5 or an unhandled rejection that ended the process on Express 4. An error that still escapes, such as one thrown by an async `onError`, goes to `next(err)`.
- 0965358: **Breaking for servers that relied on unbounded pushed authorization requests: PAR now limits what it stores and how much one client may push.**

  The PAR endpoint used to keep every form field of a push for the PAR lifetime (90 s by default). A public client authenticates with its `client_id` alone and the route is mounted on every server, so any caller could run a default server out of memory within seconds, or fill the shared store so that every other client got a 503.

  - Only the authorization request parameters that `/authorize` reads are stored; other fields are dropped.
  - `security.par.maxRequestBytes` (default `16384`, counted as UTF-8) caps the stored parameters of one push; a larger push is refused with `invalid_request`.
  - `security.par.maxPerClient` (default `100`) caps the pushes of one client within one PAR lifetime; further pushes answer `429 temporarily_unavailable` with `Retry-After`. The count lives in `stores.attempts` (`par:<clientId>`), so a multi-node deployment should share that store.

  A push larger than 16 kB, or a client that pushes more than 100 requests within the PAR lifetime, is now refused unless the option is raised. On a bare `node:http` mount, limit the request body yourself.
- 0a09e6e: **Breaking:** in `mode: 'api'` the Express login adapter now answers a failed start or callback with JSON `{ error, error_description }` and the error's status, as the Fastify adapter does, instead of calling `next(err)`. Web mode is unchanged.

  To keep the previous behaviour, pass `onError: ({ req, error }) => req.next(error)`.
- 984e14f: **Two BREAKING changes to the authorization server. Read both before upgrading.**

  **1. Consent is enforced.** For a client without `skipConsent: true` (the default, and every `/register` client), the `authenticateUser` result must carry `consent: true`. A result with a `subject` but no consent now answers `access_denied`, or `consent_required` when an `openid` request carries `prompt=none`. `prompt=consent` requires it from every client. The device flow is unchanged.

  **Action required:** return `consent: true` from your hook once the user has approved, or set `skipConsent: true` on trusted first-party clients.

  **2. The server only issues tokens for allowlisted resources (RFC 8707).** Until now `createServer` accepted any absolute URI as `resource`, so a client chose the audience of its own tokens.

  **Action required if your clients send `resource`:** list the URIs in the new `createServer({ resources: [...] })` option. Without it, every request carrying `resource` now fails with `invalid_target`. Requests without `resource` work as before.

  - A client record may declare `resources` to narrow the server list. It cannot add to it.
  - Token and refresh requests may ask for a subset of the resources bound to the grant. Anything outside it is `invalid_target`, including a `resource` on a grant that bound none.
  - **Existing grants are re-checked.** An authorization code or refresh token already bound to a resource that is not on the lists stops working, even when the request sends no `resource`. List those URIs too, or those users must authorize again.
  - A token exchange `resource` must be in `resources` as well as in `tokenExchange.audiences`.
  - A repeated `resource` parameter is now read in full instead of the last value winning, and the token `aud` is then an array.
- 2fadbbf: **Behaviour changes.**

  - `security.dpop.algs` is now enforced. Before, it was only advertised in the discovery document, and the token and PAR endpoints accepted any asymmetric proof alg. When you set it, a DPoP proof signed with an alg outside the list is rejected with `invalid_dpop_proof`. When it is not set, nothing changes. `verifyDpopForResource` takes the same optional `algs` narrowing.
  - `createServer` throws `INVALID_ARGUMENT` for a `grants` entry it does not know (for example a typo such as `client_credential`), and for a `grants` value that is not an array. Before, unknown names were silently ignored and a non-array fell back to the defaults.

  Fix: the `client_assertion` replay cache is keyed by client and `jti`, so two clients that pick the same `jti` no longer reject each other.
- 91114b4: **Behaviour change.** The device grant now honours `resource` (RFC 8707): it is validated at the device endpoint (`invalid_target` on a bad value), stored with the request, and bound to the access token `aud` and the refresh family. An `openid`-scoped device grant on an OpenID Provider also returns an `id_token`. Before, `resource` was silently ignored and no `id_token` was issued.

  A redeemed `device_code` record is now deleted (built-in stores, optional `delete(deviceCode)` on custom ones), so a replay answers `expired_token` instead of `invalid_grant`. `server.device.getByUserCode/approve/deny` accept the code in any case and with or without the hyphen. The device endpoint retries `user_code` generation when a live request already uses the candidate, instead of overwriting its reverse index.
- d486aeb: `oidc.idToken.alg` must now be an asymmetric JWS algorithm. `createIdTokenSigner` (and so `createServer`) throws `INVALID_ARGUMENT` at construction for `HS256` / `HS384` / `HS512`, as the JSDoc always promised, instead of signing an id_token that no relying party can verify without the shared secret. Switch to an RS / PS / ES / EdDSA key before upgrading if you configured an HMAC id_token.
- 5c9c185: Security: the web login flow is now bound to the browser that started it.

  Without `cookie.secret`, the login middleware kept the flow in the server store and looked it up by `state` alone, so an attacker could hand a victim their own callback URL and sign the victim in as the attacker. The middleware now sets a random HttpOnly `__Host-oauth_bind` cookie per flow and requires it on the callback.

  **Behaviour change:** `createOAuth().callback()` refuses a stored flow that was not started with a `sessionBinding` (`SESSION_MISMATCH`). Pass `sessionBinding` to both `authorize()` and `callback()`, or set `security.allowUnboundStore: true` to keep the old behaviour. Cookie mode (`cookie.secret`) and `api` mode are unchanged.
- 6d7689e: Fix: discovery documents are derived from the configuration instead of restating it.

  `@exortek/oauth2` server metadata: `token_endpoint_auth_methods_supported` lists the methods the registered clients use (plus the dynamic-registration allowlist when registration is on; a custom registry still advertises every method), `device_authorization_endpoint` appears only when the device grant is enabled, and the document now carries `request_parameter_supported`, `claims_parameter_supported: false`, `introspection_` / `revocation_endpoint_auth_methods_supported` and `authorization_details_types_supported` (when an allowlist is configured). `server.metadataDocument()` returns the document as a plain object. **Behaviour change:** `createServer` throws `INVALID_ARGUMENT` for an OpenID Provider (`oidc.idToken`) without `jwksUri`, which OIDC Discovery makes REQUIRED; add `jwksUri`.

  `@exortek/oidc`: `createProvider({ server })` extends `server.metadataDocument()` (grant types, auth methods, response modes and endpoints come from the server; `endpoints.authorization` / `token` become optional) and refuses a server with a different issuer. Without `server`, `response_modes_supported` is `['query']` (it used to advertise `fragment`, which the authorization server rejects).
- 36b8f22: Security: the authorization server refuses `authorization_details` unless `authorizationDetailsTypes` is configured, and caps it at 8 KB.

  Without an allowlist every `type` used to pass and the client-supplied objects were copied into the signed access token, so a client could self-assert any grant (for example a `payment_initiation`). **Behaviour change:** servers that accepted RAR without an allowlist now answer `invalid_authorization_details`. List the types you support, or set `authorizationDetailsTypes: '*'` to keep the old accept-all behaviour.
- 2fd87a4: **Behaviour change.** Relying-party callback hardening:

  - A provider `error` on the callback is interpreted only after the flow `state` has been validated, and its free-text `error_description` now lives in `details`, not in the error `message`. Before, a forged cross-site link could plant attacker text in the victim's error.
  - OIDC `id_token` checks: `azp`, when present, must equal the client id (also for a single audience); an OIDC callback whose session carries no `nonce` is refused with `NONCE_MISMATCH`. New provider options `requireAtHash` (refuse a token without `at_hash` when an access token was issued) and `idTokenMaxAge` (refuse an old `iat`), both off by default.
  - `clientAuth: 'basic'` now form-urlencodes the client id and secret before base64 (RFC 6749 §2.3.1), so a secret containing `:`, `+`, `%` or non-ASCII characters authenticates correctly.
- 6885779: Access tokens are now revocable and secrets are no longer stored in clear text.

  - **Revocation.** `/revoke` on an access token used to answer 200 and change nothing, and a code replay or refresh-token reuse only burned the refresh family: access tokens already issued stayed `active` at `/introspect` for their lifetime. There is now an optional `stores.revocation` deny-list (`revoke(key, ttlMs)` / `isRevoked(key)`; in-memory default, `createRedisRevocationStore` for a cluster). Access tokens carry the family id as a `fid` claim; `/revoke` deny-lists an access token's `jti`, and replay, reuse and family revocation deny-list the `fid`. `/introspect` and token exchange treat a revoked token as inactive. A resource server that validates JWTs locally still sees revocation only through introspection or expiry.
  - **Atomic code redemption.** New optional `authCode.redeem(code)` (built into the memory and Redis stores) claims a code and keeps its record, so a replay that races the first redemption, or follows one that failed on the PKCE verifier, still finds and revokes the family. The family id is minted at the authorize step.
  - **Digests at rest.** Authorization codes, refresh tokens and device codes are stored under `base64url(sha256(secret))`, for built-in, Redis and custom stores alike. **Upgrade note:** records written by an earlier version are no longer found, so refresh tokens and pending codes issued before the upgrade stop working and users sign in again.
  - **Login round-trips.** `authenticateUser` may return `{ response }` (for example a redirect to a login page) without deciding. A pushed `request_uri` or a request object's `jti` is now spent by the final allow or deny instead of on first sight, so the return trip to the same `/authorize` URL no longer fails. Stores without `peek` still consume the `request_uri` up front.
- ca168d3: Security: harden the RP flow cookie, custom registries, in-memory stores, Redis redemption and email linking.

  - The login middleware's flow cookie defaults to `__Host-oauth_flow` when `cookie.secure` is on and `cookie.path` is `/` (plain `oauth_flow` otherwise), so a sibling subdomain cannot plant one. It is now expired when a callback fails, not only when it succeeds. `sealFlowSession` / `openFlowSession` are exported for adapters that carry their own cookie. **Behaviour change:** a deployment that reads the cookie by its old name must pass `cookie.name: 'oauth_flow'`.
  - Records returned by a custom client registry go through `defineClient`: invalid redirect URIs or missing secrets are `invalid_client`, and `isPublic` is derived from `tokenEndpointAuthMethod`.
  - The default auth-code, PAR and device stores and the replay cache are capped (`maxKeys`, default 100000). A full store refuses the new key and the endpoint answers `503 temporarily_unavailable`; live grants are never evicted. Rate limiting is still the host's job.
  - The Redis stores use `GETDEL` or a Lua `EVAL` for single-use redemption and throw at construction if the client has neither. Device `lastPolledAt` moves to its own key so a poll cannot overwrite an approval, and a denied or redeemed grant cannot be revived.
  - **Behaviour change:** `security.unverifiedEmail` is `'omit'` by default. An email the provider does not report as verified is moved from `user.email` to `user.unverifiedEmail` (the `EMAIL_UNVERIFIED` warning stays). Use `'warn'` for the previous behaviour or `'reject'` to fail the login.
  - **Behaviour change:** Entra/Azure/Microsoft logins fail unless the id_token issuer matches its `tid`; `user.tenantId` is exposed, `allowedTenants` pins tenants, and `emailVerified` is only true when `xms_edov` is set.
- 8b06e8c: **Behaviour change:** the authorization server now refuses a request object without the header
  `typ: 'oauth-authz-req+jwt'` (RFC 9101 §10.8), at `/authorize` and `/par`. Update clients that sign
  request objects to set it. If a client library cannot, `security: { allowUntypedRequestObject: true }`
  also accepts a missing `typ` or `JWT` (not recommended).

  Client authentication (`private_key_jwt` / `client_secret_jwt`) now refuses a JWT typed as a request
  object, or carrying `response_type`, `redirect_uri` or `code_challenge`. Before this, a request object
  with `iss` and `sub` set to the client id, which travels through the browser, could be replayed as a
  client assertion.
- 4f36c60: Harden the relying-party flow and the login adapters: id_token, UserInfo, token and discovery answers are checked where they used to be taken on trust, adapter options that could never work are refused when the adapter is built, and login responses stay out of caches.

  **Breaking changes**

  - **Breaking:** an id_token without `exp` or `iat`, or with a `typ` other than `JWT`, is refused with `ID_TOKEN_INVALID` (OIDC Core §2).
  - **Breaking:** when the login has an id_token, a UserInfo response whose `sub` is missing or differs from the id_token `sub` is refused with `SUB_MISMATCH` (OIDC Core §5.3.2). A response without `sub` used to be merged into the profile.
  - **Breaking:** a token response (callback or `refresh`) with a `token_type` other than `Bearer` is refused with `TOKEN_EXCHANGE_FAILED`. A response without `token_type` is still taken as bearer, with a new `TOKEN_TYPE_MISSING` warning at the callback. `refresh` and `revoke` refuse a `200` answer that carries an `error` member, and a JSON array is not a token response.
  - **Breaking:** `refresh` verifies an id_token in the answer as at login (signature, `iss`, `aud`, `exp` / `iat`, `at_hash`), without a nonce, and takes `{ sub }` to refuse one for another user with `SUB_MISMATCH`.
  - **Breaking:** `discover` and a discovered provider accept an https issuer only (http only on a loopback host) and require every endpoint in the document to be https when the issuer is. `discover` takes an `allowHost(hostname)` gate that is checked before the first fetch and on every endpoint. The returned document is a copy.
  - **Breaking:** a flow session without a numeric `createdAt` is expired. A session from a custom store that dropped the field used to be accepted forever.
  - **Breaking:** fields from the callback request (Apple's first-login `user`) can fill only `name` and `picture`, never `sub`, `email` or `emailVerified`.
  - **Breaking:** an Entra `tenant` must be a GUID (any case) or one of `common`, `organizations`, `consumers`; a domain name is refused at construction.
  - **Breaking:** the login adapters refuse `cookie.sameSite: 'strict'`, with which the provider's redirect back never carries the flow cookie, and `cookie.secure: false` when a provider uses `form_post`, at construction instead of at the first login.
  - **Breaking:** a `form_post` callback body over 16 KiB is refused from its `content-length` or as soon as it passes the limit, and the connection is closed. One POST callback path cannot be mounted by two login adapters.
  - **Breaking:** an `api`-mode callback must be `application/json`; a form or text body is refused with `INVALID_ARGUMENT`.
  - **Breaking:** a `Map` is refused as flow `store` (its entries never expire). The login adapters no longer write the flow session into a store when the cookie or the client carries it, and web mode refuses a top-level `secret` (it belongs in `cookie.secret`).
  - **Breaking:** web mode without `onSuccess` throws `INVALID_ARGUMENT` when the adapter is built, on Express unless `attach` is set explicitly. The default success body no longer includes `user.raw`.
  - **Behaviour change:** every login response sets `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
  - **Behaviour change:** a refused unverified email answers `403` instead of `500`.
  - **Behaviour change:** a JWKS that cannot be loaded is reported as `NETWORK_ERROR` (502), not as an invalid id_token.
  - **Behaviour change:** a discovered provider follows the discovery cache, so a moved `jwks_uri` or endpoint is picked up once the cached document expires, without a restart.

  **Fixes**

  - A refused secondary email call (GitHub, Bitbucket without the email scope) no longer fails the login; it adds an `EMAIL_UNAVAILABLE` warning, and the call runs alongside UserInfo.
  - `mapStandardClaims` reads `email_verified: "true"` as verified.
  - A granted scope sent comma-separated or as an array is read as a list.
  - An authorization endpoint that already has a query keeps it.
  - The flow cookie is cleared with the attributes it was set with.
  - Provider error messages name the URL without its query.
- ce47c0c: Refuse a JARM configuration that cannot sign, and name the missing body parser.

  - **Breaking:** `createServer({ jarm })` with a `jarm` value that is not an object carrying `signingKey` throws `INVALID_ARGUMENT`. It used to be dropped silently, so a server configured with `jarm: { alg: 'ES256' }` neither advertised nor signed JARM responses. Pass `jarm: { signingKey, alg }`.
  - When an adapter hands the token or registration endpoint no body at all, the error description now says so: `missing grant_type (the request has no parsed body: mount a body parser, …)` instead of only `missing grant_type`. The usual cause is an Express app without `express.urlencoded()` (or `express.json()` for `/register`). The error code and status are unchanged.
- bfbf2a0: Harden the authorization server: revocation reaches every token of a family, configuration and protocol inputs that used to be accepted silently are refused, and the in-memory limits hold against one busy caller.

  **Breaking changes**

  - **Breaking:** `stores.authCode` or `stores.refresh` without `stores.revocation` throws `INVALID_ARGUMENT`. A per-process deny-list refused a revoked access token or family only on the node that handled the revocation. `createRedisAttemptStore(redis)` is new, for the user_code and PAR counters across nodes.
  - **Breaking:** `defineClient` type-checks `scope`, `grantTypes` and `responseTypes` (string lists; `responseTypes` only `code`), `jwksUri`, `jwks` (`{ keys: object[] }`) and the flags `skipConsent`, `requirePushedAuthorizationRequests` and `dpopBoundAccessTokens` (booleans). A database record in RFC 7591 shape (`"scope": "read write"`, `"skipConsent": "false"`) used to fail open.
  - **Breaking:** `security.fapi`, `security.par.required`, `security.dpop.required` and `security.dpop.nonce` must be booleans, `security.dpop.algs` a non-empty list of asymmetric algorithms, `device.interval` an integer of at least 0. Truthy strings left the switch off.
  - **Breaking:** a `security.rateLimit` verdict that is neither a boolean nor `{ allowed: boolean }` throws `INVALID_ARGUMENT` instead of letting the request through.
  - **Breaking:** an `authTime` from `authenticateUser` that is not integer unix seconds at most 60 s in the future answers `500 server_error`. A millisecond value used to satisfy every `max_age`.
  - **Behaviour change:** `prompt=none` with a hook that returns `{ response }` answers `interaction_required` instead of showing the page.
  - **Breaking:** `/authorize` answers `405` to methods other than GET and POST. `HEAD`, which both frameworks route to GET handlers, ran the hook and minted a code.
  - **Breaking:** every request object needs a `jti`, also outside PAR and FAPI. One object used to be redeemable until its `exp`.
  - **Behaviour change:** with `response_mode=jwt`, error responses are signed JARM responses too, and the metadata advertises `authorization_signing_alg_values_supported`.
  - **Breaking:** PAR validates the request at push time as `/authorize` does (registered `redirect_uri`, PKCE, `response_type`, scope ceiling, resources, `authorization_details`), and a `dpop_jkt` that differs from the DPoP proof's key is `invalid_request`.
  - **Breaking:** a client assertion must name the issuer as its only audience, its `iat` may be at most 60 s in the future, a `client_id` in the body must match it, and a second credential (Basic header or `client_secret`) next to it is refused.
  - **Breaking:** token exchange refuses a `requested_token_type` other than the access-token type, and any `actor_token`, with `invalid_request`.
  - **Breaking:** `/device_authorization` is mounted and answers only when the device grant is enabled; otherwise `unauthorized_client`.
  - **Breaking:** while `device.attemptLimit` is on (the default), `server.device.getByUserCode`, `approve` and `deny` throw `INVALID_ARGUMENT` without `{ key }`. Without a key, guesses were not counted.
  - **Breaking:** for an issuer with a path, the metadata documents move to `/.well-known/oauth-authorization-server/<path>` (RFC 8414 §3.1) and `/<path>/.well-known/openid-configuration` (OIDC Discovery §4). An optional endpoint set to `''` is no longer mounted; `authorization` and `token` cannot be switched off.
  - **Breaking:** dynamic registration gives a registrant that sends no `scope` the `registration.defaults.scope` or no scope at all (it used to get every server scope); a requested `scope` on a server without `scopes` is refused and `registration.open` without `scopes` throws; `jwks` with `jwks_uri` is refused; `jwks_uri` must be https and pass the host gate at registration, which now also refuses single-label and `*.svc` names, `64:ff9b:1::/48` and `::ffff:0:0:0/96`; `createClientRegistry` holds at most `maxDynamicClients` (default 10 000) registered clients and answers `503` past that.
  - **Breaking:** a DPoP proof whose RSA key has a modulus above 4096 bits or an exponent above 4 bytes is refused.
  - **Behaviour change:** the in-memory jti replay cache holds at most 10 000 ids per client (`security.replay.maxPerClient`) under the 100 000 total (`security.replay.maxEntries`); a client past its share gets `503`.
  - **Behaviour change:** the in-memory refresh store holds at most `maxKeys` records (default 100 000) and answers `503` past that.
  - **Behaviour change:** the metadata lists `token_endpoint_auth_signing_alg_values_supported`, `request_uri_parameter_supported: false`, `require_request_uri_registration: false`, every DPoP algorithm actually accepted, and `none` for revocation when public clients exist.

  **Fixes**

  - Access tokens from the device grant and from token exchange carry the token family, so revoking the refresh token or the subject token's family revokes them.
  - `authorization_details` survive a refresh.
  - The refresh grant refuses an expired record itself, and checks the owning client before reuse detection, so another client cannot burn a family.
  - An OpenID Provider whose `scopes` list omits `openid` accepts `openid` requests.
  - `const { approve } = server.device` works.
  - A custom registry's `register` is called on the registry, so a class with `#private` fields works; a client's inline JWKS is imported once.
  - A DPoP proof's `htm`, `htu`, `iat` and `jti` are checked before its signature.
  - On a Fastify app without a form parser, the server plugin parses form bodies for its own POST routes.

  **Features**

  - `authenticateUser` may return a narrower `scope` and fewer `authorizationDetails` than were asked for.
  - `oidc.idToken` accepts a ready `{ alg, sign }` signer, such as an `@exortek/oidc` provider's `idTokenSigner`.
  - The server's openid-configuration route answers with the document of an `@exortek/oidc` provider built on it, whichever was mounted first; `oauth2Handlers()` gains `openidConfiguration`.
- c7599f3: Authorization server stores and remote fetches: supported Redis clients (code, PAR, refresh, device and revocation stores), Redis Cluster, device code expiry and validated fetch limits.

  **Breaking changes**

  - **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
  - **Breaking:** the Redis store refuses, with `INVALID_ARGUMENT` naming the command, a client that lacks the set commands it needs (`sadd`, `srem`, `smembers`, or their camelCase forms). Such a client used to be accepted and kept no per-user index, so listing and "revoke all" silently did nothing.
  - **Behaviour change:** the Redis device store treats a device code past its `expiresAt` as absent, so it cannot be redeemed, and an approve that races the expiry no longer stores the code again without an expiry.
  - **Breaking:** the counter store behind replay and attempt limits refuses a TTL that is not a positive finite number of milliseconds (`NaN`, `undefined`, a string, `0`), and a Redis reply that is not `[count >= 1, ttl]`, with `STORE_ERROR`. The memory store used to keep such an entry forever.
  - **Breaking:** remote fetches refuse a URL whose scheme is not `http:` or `https:` (for example `data:` or `blob:`) before any request. A `304` response is handed to the caller instead of being reported as a redirect, and a JSON body that starts with a UTF-8 byte order mark now parses.
  - **Behaviour change:** client secret and other string comparisons return `false` for a value that is not a string, and compare UTF-16 code units, so two different lone surrogates no longer compare equal.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with an error (`INVALID_ARGUMENT` where the option is validated up front; a plain `Error` from the remaining call sites). It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - `discover(issuer, { timeout })` refuses a `timeout` that is not an integer between 1 and 2147483647 ms with `INVALID_ARGUMENT` before any request; `NaN`, a string or `0` used to fail as a raw `TypeError`.
  - Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation.
  - Code redemption, refresh rotation and device redemption keep their win when ioredis resends the claim after a dropped connection.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- 92f57c3: Add `close()` to the authorization server returned by `createServer`. It stops the sweep timers of the in-memory stores the server built itself, so a server that is shut down or rebuilt no longer leaves timers running. Stores passed in `stores` are not touched. It is safe to call more than once.
- a298010: `defineProvider` also accepts a function `(appOptions) => definition` for presets whose endpoints depend on a per-app value such as a tenant or API version, and an `oidc` definition may now omit `mapUser` to get the standard-claims mapping.
- bda8a84: `@exortek/oauth2` exports `discover(issuer, { ttl, timeout, fetchImpl })`. Its cache now holds at most 100 issuers.

  `@exortek/oidc/client` uses it for `endSessionUrl` instead of fetching the discovery document a second time. The
  document must now also carry `authorization_endpoint` and `token_endpoint`, as the login flow already requires.
- 0d384b5: `@exortek/oauth2` exports `mapStandardClaims`, the `mapUser` for providers that return the registered OIDC claims.
  `@exortek/oidc/client` uses it instead of its own copy.
- 124a0b3: The adapters now mount `/authorize` and `/end_session` for a form-encoded `POST` as well as `GET` (RFC 6749 §3.1, OIDC
  Core §3.1.2.1, RP-Initiated Logout §2). `POST` needs a form body parser: `express.urlencoded()` on Express,
  `@fastify/formbody` on Fastify.

  If your app registers its own `POST` route on either path next to `mountOAuth2Server`, `oauth2ServerPlugin`,
  `mountOidcProvider` or `oidcProviderPlugin`, the two now collide: move yours to another path.
- aad8d70: `@exortek/oidc/client`: `handleCallback` now returns the UserInfo response itself as `userinfo`. It used to return the
  `id_token` claims with UserInfo merged over them, so `userinfo` also carried `iss`, `aud`, `exp` and `nonce`. The merged
  set is still on `user.raw`, and the `id_token` payload on `claims`. `userinfo` is `undefined` when the provider has no
  UserInfo endpoint.

  `@exortek/oauth2`: the callback result also carries `idTokenClaims` and `userinfo`.
- 6e6177f: Sign in with Apple now works through the Express and Fastify login middleware.

  - Apple delivers its callback as a cross-site POST (`response_mode=form_post`). `mountOAuthLogin` and `oauthLoginPlugin` register that POST route and read the urlencoded body themselves (16 KiB cap, other content types refused). If you mount the handlers on your own routes, register `post` next to `get` for the callback path.
  - The flow / binding cookie of a `form_post` provider is `SameSite=None; Secure`, and `cookie.secure: false` is refused for it. Other providers keep `SameSite=Lax`.
  - `apple({ clientId, teamId, keyId, privateKey })` mints, caches and renews the ES256 client secret. A static `clientSecret` still works.
  - The name Apple sends on first authorization appears as `user.name` on that callback.
  - The Apple preset declares its revocation endpoint, so `oauth.revoke('apple', …)` works (account deletion).
  - `createOAuth` gains `callbackMethod(name)`.

  Not yet tried against the real Apple service: the form_post callback, client secret and revocation are covered by tests against a local stand-in only. Please report any difference you see with a live Apple account.
- 93c1544: Authorization endpoint and issuer hardening.

  - `authenticateUser(req, ctx)` now receives `{ clientId, scope, prompt, maxAge, acrValues, loginHint, idTokenHint }`. For `openid` requests the server enforces `prompt=none` (redirects `login_required` when no user is signed in; combining it with another value is `invalid_request`) and `max_age` (the hook must return `authTime`; a missing or older one redirects `login_required`). The hook may also return `acr`, `amr` and `sid`, which land in the id_token.
  - Loopback redirect URIs (`http://127.0.0.1`, `http://[::1]`) match on any port, per RFC 8252 §7.3. `localhost` and every other host still match exactly.
  - `jwtIssuer` now rejects an unsupported algorithm, a too-short HMAC secret, or a key of the wrong type when it is constructed, instead of failing on the first token request.
- 984e14f: The `authenticateUser` hook now also receives `redirectUri`, `resource` (array) and the parsed `authorizationDetails`, so a consent screen can show what is being granted. New client option `skipConsent` (default `false`) reaches the hook as `ctx.skipConsent`; it is `false` for requests with `prompt=consent`, and dynamically registered clients never have it. Consent enforcement is described in the major entry.
- d477d23: `server.device.getByUserCode`, `approve` and `deny` accept an optional `{ key }` (caller IP or session) and now count failed `user_code` lookups per key. After 5 failures in 15 minutes (`device.attemptLimit: { max, window }`, or `false` to disable) every call for that key throws `OAuth2Error` with the new code `RATE_LIMITED` (HTTP 429), even for a correct code. A successful lookup does not reset the count. Calls without a `key` are not limited. A shared counter can be supplied as `stores.attempts` (`incr`, `peek`).
- 979b7f9: Authorization server metadata now includes `tls_client_certificate_bound_access_tokens: true` (RFC 8705 §3.3) when the server offers `tls_client_auth` or `self_signed_tls_client_auth`. Tokens were already certificate-bound; only the advertisement is new.
- 7e2cfd9: `authenticateUser` now also receives the OIDC `ui_locales`, `claims_locales`, `display` and `claims` request parameters (`uiLocales`, `claimsLocales`, `display`, `claims`). `claims` is parsed from JSON and handed over as is; the server does not act on it. An unknown `display` value or a `claims` value that is not a JSON object is rejected with `invalid_request`. Plain OAuth requests without the `openid` scope are unchanged.
- 9095d1b: The Express and Fastify server adapters no longer register `/.well-known/openid-configuration` when an `@exortek/oidc` provider built with `createProvider({ server })` owns it, so a single document is served. A new `openidConfiguration` option (`mountOAuth2Server(app, server, { openidConfiguration })`, and the Fastify plugin option) forces the route on or off.
- f04ac7e: New `ErrorCode.STORE_ERROR` (500). Redis refresh and replay stores: EVAL failures and other failing Redis commands are now `OAuth2Error` `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error. A missing or incomplete client now throws `INVALID_ARGUMENT` instead of a `TypeError`.
- 81a9290: Authorization server: signed request objects can now be required (RFC 9101 §10.5).

  - `security.requireSignedRequestObject` (server-wide) and `requireSignedRequestObject` (per client), both default `false`. A client cannot relax a server-wide `true`.
  - When required, `/authorize` accepts only a signed `request`, or a `request_uri` for a request pushed to `/par` as a signed request object, and `/par` requires `request`. Anything else is `invalid_request`.
  - Metadata includes `require_signed_request_object: true` when the server-wide setting is on.
  - Dynamic registration accepts `require_signed_request_object`.
  - Passing `requireSignedRequestObject` at the top level of the `createServer` config is refused, since it belongs under `security`.
- 98a76e3: New `security.rateLimit(req, endpoint)` hook gates every authorization-server endpoint except discovery metadata, so any rate limiter can be plugged in. Returning `false` or `{ allowed: false, retryAfter }` answers `429` with `temporarily_unavailable` (and `Retry-After` when given); the authorization endpoint never redirects on a denial. The Express and Fastify adapters now pass the client address as `req.ip` (it follows the framework's trust-proxy setting).
- 979b7f9: `createServer` accepts `onError(err, { endpoint })`, called once for every failed request with the `ServerError` behind the response, or the unexpected error that becomes `server_error`. It only observes: the response is unchanged, and its return value and errors are ignored. `err.detail`, when present, holds the precise reason; messages may contain driver text.

### Patch Changes

- a9280c8: Docs: the README no longer presents `security.fapi` as the FAPI 2.0 profile. The switch requires PAR, DPoP and a `jti` on request objects; FAPI 2.0 also needs confidential clients with `private_key_jwt` or mTLS and PS256 / ES256 / EdDSA, which are configured per client.
- a9280c8: Docs: the README's OpenID Provider sample passes `jwksUri`, which `createServer` requires with `oidc.idToken` (it threw `an OpenID Provider (oidc.idToken) requires jwksUri`). The README also says the server does not serve that document and points to `createProvider({ jwks })` from `@exortek/oidc/provider` to publish the key.
- 0965358: A refresh token written while its family was being revoked is now refused. Burning a family (reuse detection, a replayed code, `/revoke`) used to list the family's refresh tokens, flag each, and deny-list the family id last, while the refresh grant and `/introspect` looked only at the presented token's own flags. A successor written by an overlapping rotation, or the first refresh token of an overlapping code redemption, stayed valid, so a thief refreshing in a loop survived reuse detection and `/revoke` on the Redis stores.

  The family id is now deny-listed first and checked by the refresh grant and `/introspect`. `createRedisRefreshStore` also writes a family marker before it flags the members, and `get` reads every token of a marked family as revoked, so the guarantee holds when only the refresh store is shared across nodes. `RefreshStore.revokeFamily` takes the remaining family lifetime as an optional second argument (`ttlMs`); custom stores may ignore it. The Redis refresh store's `get` costs one more `GET`.
- 50001e9: Fastify: the authorization server routes (`oauth2ServerPlugin`, `oauth2Handlers`) and the OpenID Provider routes (`oidcProviderPlugin`) now return the reply they send. Without it, an `onSend` hook that awaits I/O made Fastify send each response a second time: the client got the first one, but every request logged a 500 "Cannot write headers after they are sent" and a "Reply was already sent" warning, and the `onSend` and `onError` hooks ran twice.
- a63b116: Redis stores: two stores that share a `keyPrefix` no longer share, and empty, each other's per-user index.

  The session, API-key, magic-link and OAuth refresh-token stores keep an index set per owner at `<keyPrefix><indexPrefix><value>`. The session and API-key stores both use `u:`. An application that gave both the same `keyPrefix` got one set holding session ids and API-key ids, and every read of it removed the other store's ids as stale. After that, `revokeAllForUser` of either store revoked nothing, `listByUser` was empty and `countActive` reported 0, without any error.

  The index set is now named per store kind: `<keyPrefix>u:sess:<uid>`, `<keyPrefix>u:apikey:<userId>`, `<keyPrefix>e:mlink:<email>`, and `u:refresh:<familyId>` under the OAuth refresh-token prefix. For this release the set under the old name is still read (never written), so index entries written before the upgrade stay reachable; an entry whose record belongs to another store is skipped instead of removed. Each index read now sends one extra `SMEMBERS` / `SCARD` for the old set, in parallel.

  Redis record updates that do not start from a record the caller just read (API-key `update`, OAuth refresh-token updates) now write through a compare-and-set script and retry when the record changed in between, so two updates that cross both land.
- cd31f27: `createServer` no longer leaves sweep timers running when it throws. The default in-memory stores are built before the rest of the configuration is checked; their timers are now stopped if a later check fails, and the original error is rethrown unchanged.
- 92f57c3: The published type declarations are now type-checked against the source. Several public types that used to resolve to `any` are now concrete: `ResolvedProvider`, the `jwksOptions` provider option (which pointed at a type `@exortek/jwks` does not export from its root) and the `stores` of `createServer`. `OAuthConfig.baseUrl` and `callback` are now optional, as they already were at runtime when every provider sets `redirectUri`. TypeScript code that relied on the loose types may need adjusting; runtime behaviour is unchanged.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 0a09e6e: The login adapters no longer put the message of an unexpected or server-side error in a response: it answers `server_error` with a fixed description. A 4xx `OAuth2Error` is described as before. This covers both modes on Fastify, which previously echoed every message (including one thrown by `onSuccess`) and now writes server-side failures to `request.log`, and `api` mode on Express; in `web` mode Express still passes the original error to `next(err)` and writes nothing itself. Use `onError` to see the original error on either framework.
- 0a09e6e: The RP login adapters now give the flow cookie the lifetime set by `createOAuth`'s `security.maxAuthAge` instead of a fixed 10 minutes, so a longer window is no longer cut short and a shorter one no longer leaves a dead cookie behind. `cookie.maxAge` still overrides it.
- 757a131: The Redis auth-code, PAR, device and revocation stores now reject a missing or non-Redis client with `INVALID_ARGUMENT` when they are created, instead of failing with a `TypeError` or on first use.
- 757a131: The Redis refresh store's `rotate` now resolves `false` for a token that has no record, as the in-memory store does, instead of persisting a successor for it.
- 5cb8a24: Make the replay key for client assertion and request object `jti` values unambiguous. A client id containing `:` could
  share a record with another client, so one of them had a fresh `jti` refused as a replay. The key format changes, so
  replay records start over once on upgrade: a `jti` used just before the upgrade is accepted one more time within its
  remaining lifetime (at most five minutes).
- c205fb1: The `ServerConfig` type now declares `jarm`, `device`, `introspection` and `authorizationDetailsTypes`, and `Endpoints` declares `registration`, so TypeScript no longer rejects these supported options.
- 9e107ff: Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
- 2e630f1: The authorization endpoint now answers a malformed request (invalid JSON body, non-object descriptor) with a rendered `400 invalid_request`, like the other endpoints, instead of throwing.
- be36ca8: `/token`, `/par`, `/introspect`, `/revoke` and `/device_authorization` no longer reveal which client ids exist or how they are registered. An unknown `client_id`, a wrong secret, a wrong authentication method, a bad assertion or certificate, and a public client calling `/introspect` now all return the same `invalid_client` / `invalid client credentials` response. A request object naming an unknown client now returns `invalid_request` / `request object signature is invalid`, the same as a bad signature.

  `error_description` texts change: the method-specific messages (`client must authenticate with …`, `public client must not present a client_secret`, `client keys could not be resolved` and similar) are no longer sent. The precise reason is kept on `ServerError.detail`, which is never written to a response. Failures after a client assertion's signature has verified (`exp`, `jti`) keep their specific messages.
- 9e1216d: Discovery documents are now checked before use. oauth2 rejects a discovered authorization, token, userinfo, jwks or revocation endpoint that is not https (http stays allowed for loopback hosts). oidc applies the same check to the endpoints in the OP metadata and expires its per-issuer cache after 24 hours (`ttl` option). Registered private-use redirect schemes must now be a reverse domain name such as `com.example.app`, and script-style roots (`javascript`, `data`, `vbscript`, `file`, `blob`, `about`) are refused.
- 1938f66: The Express login adapter now appends its flow cookies instead of replacing the `Set-Cookie` header, so cookies set earlier in the middleware chain are no longer dropped.
- 1b4c418: In-memory server stores: a bad `maxKeys` now throws `OAuth2Error` `INVALID_ARGUMENT` instead of a `TypeError`.
- 74edc61: Fix: `pasetoIssuer` handed the access-token lifetime to `@exortek/paseto` as a bare number of seconds, which paseto reads as milliseconds, so a `10m` lifetime minted tokens that expired after 600 ms (while `expires_in` advertised 600 s). The lifetime is now passed with a unit.
- 898680c: `createOAuth` no longer writes per-hub state onto the provider descriptor you pass in. Sharing one descriptor between two hubs made the first hub send the second hub's `redirect_uri`. An unparsable `redirectUri` override now throws `OAuth2Error` (`INVALID_ARGUMENT`) instead of a raw `TypeError`.
- 1b4c418: Redis auth-code, PAR, device and revocation stores: a failing Redis command is now `OAuth2Error` `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error.
- a3cac73: Refresh tokens are bound to the DPoP key only for public clients (RFC 9449 §8). A confidential client authenticates at the token endpoint already, so its refresh token no longer pins a key and the new access token is bound to the key that signs the refresh request. Introspecting a refresh token now returns `exp`.
- 15fa25b: Dynamic client registration now awaits `registry.register`, so an async (database-backed) registry works. Before, the `201` response carried no `client_id`, and a rejected registration was never mapped to `invalid_client_metadata`. A registry that returns no client with a `clientId` now answers `500 server_error`. The `ClientRegistry` type declares the optional `register` method.
- a3cac73: Dynamic client registration rejects `response_types` other than `code` with `invalid_client_metadata`. The server only implements the code flow, so a client could previously register for types it can never use.
- 2e630f1: Dynamic client registration reads the initial access token like the other packages read a Bearer header: extra spaces after `Bearer` are accepted, and a header with anything after the token is refused instead of truncated.
- 979b7f9: Authorization server: a numeric `max_age` in a signed request object (direct or pushed) is no longer refused. OIDC Core §6.1 makes request object claims JSON values, so it arrives as a number.
- 373cb75: Request object replay and claim checks (RFC 9101 §10.8).

  - A request object `jti` is now single-use per client instead of server-wide, so one client can no longer use up another's. It shares the client assertion namespace: a `jti` spent by one cannot be spent by the other. A client that reuses one `jti` for both JWTs of a PAR request is now refused.
  - A request object whose `sub` is the `client_id` is refused.
  - A request object pushed to `/par`, or any request object under `security.fapi`, must carry `jti`.
- 36b8f22: Security: another client can no longer burn an authorization code or a PAR `request_uri` it cannot redeem.

  The code grant deleted the code before checking which client presented it, and the authorize endpoint consumed a `request_uri` before comparing `client_id`. Anyone who saw either value (a `request_uri` travels in the browser URL) could invalidate the victim's flow. Stores may now implement an optional `peek(key)`; the built-in memory and Redis stores do. The client and `redirect_uri` are checked on the peeked record, then the artifact is consumed atomically. A wrong `code_verifier` from the right client still burns the code. Custom stores without `peek` keep the old consume-first behaviour.
- 6d7689e: Fix: unauthenticated callers can no longer provoke `500 server_error`. A malformed percent-escape in a Basic `Authorization` header is treated as an unparseable credential (`invalid_client`), and a client `jwks_uri` that is down or unreachable answers `invalid_client` for `private_key_jwt` assertions and `invalid_request` for JAR request objects.

  Security: the default `jwks_uri` host gate under dynamic registration could be bypassed with `[::ffff:7f00:1]` (the form URL parsing produces for IPv4-mapped addresses), trailing-dot names such as `localhost.`, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) and IPv4-compatible addresses. Addresses are now judged from their 16 bytes with embedded IPv4 re-checked, one trailing dot and any zone id are stripped, and `192.0.0.0/24`, `198.18.0.0/15`, Teredo and documentation ranges are refused. A literal check still cannot stop a public name that resolves to a private address; keep `security.allowJwksHost` or an egress proxy for that.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- ca3e7e9: Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
- 1f6fbbb: The in-memory counter store now throws a typed error (`code: 'STORE_FULL'`) instead of a bare `Error` when every slot holds a live key. Live keys are still never evicted.
- 3bd8662: Rebuilt with an updated internal counter store. No behaviour change: single-use markers are still never evicted.
- 97e21ac: Follow the hardened JOSE packages.

  oauth2 and oidc now require `@exortek/jwt`, `@exortek/jws`, `@exortek/jwe`, `@exortek/jwk`, `@exortek/jwks` and `@exortek/paseto` at their new majors; an application that imports an older major of one of them directly ends up with two copies, and `instanceof` checks fail across them. Behaviour is kept where these packages had their own rule: client assertions and request objects still answer "must set exp" for a missing `exp`, and a logout `id_token_hint` without `exp` is still accepted.

  oauth2 and password: a failed network request (JWKS, discovery, the HIBP range API) no longer appends the underlying error text to the message, since Node includes the full request URL there; the original error is available as `cause`. oauth2's `allowJwksHost` gate is now awaited before every JWKS fetch, so an async gate works and only `true` passes.
- b497978: Fix the published TypeScript declarations, which named types they never declared.

  - Every provider preset (`google`, `github`, `okta`, …) was declared as `(appOptions: ProviderAppOptions & Record<string, any>) => ResolvedProvider` with neither type in the file. With `skipLibCheck: false` a project failed to compile inside `node_modules`; with `skipLibCheck: true` both names became `any`, so a wrong or misspelt option and any member access on the result went unchecked. The presets are now typed as `ProviderFactory`: `clientId` must be a string, unknown options are refused, `okta` requires `issuer`, `facebook` takes `version`, and the result is a `ResolvedProvider`.
  - `createOAuth().callback()` declared its `user` and `warnings` with undeclared names (`NormalizedUser`, `Warning`), and the server's `idTokenSigner` an undeclared `IdTokenInput`. They now resolve. `NormalizedUser` also lists `unverifiedEmail` (set when `security.unverifiedEmail` is `'omit'`) and `tenantId` (Entra presets).
  - `onSuccess` / `onError` of the Express and Fastify login adapters were typed `(ctx: object) => unknown`, so `onSuccess: ({ res, user }) => …` did not compile under `strict`. They now receive the callback result plus the native request / response.
  - The root entry exports the types `NormalizedUser`, `NormalizedUserFields`, `Warning`, `CallbackResult`, `ProviderAppOptions`, `ProviderDefinition`, `ProviderFactory` and `ResolvedProvider`. `defineProvider` takes the options type of a custom preset as a type parameter.

  No runtime change. TypeScript code that passed options a preset does not accept now gets a compile error.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.
- Updated dependencies
  - @exortek/jwe@3.0.0
  - @exortek/jwk@2.0.0
  - @exortek/jwks@2.0.0
  - @exortek/jws@2.0.0
  - @exortek/jwt@3.0.0
  - @exortek/paseto@3.0.0

## 2.0.0

### Major Changes

- 3b047e7: `pasetoIssuer` requires typed PASETO keys (`generateKeyPair()` or `keys.secret` / `keys.public` from `@exortek/paseto`) and checks their purposes at configuration time.
- b54218e: Authorization-server and RP hardening. Several defaults are stricter, so this is a major release.
  
  **Security fixes**
  
  - Every grant caps the granted scope at the client's registered `scope` ∩ the server's `scopes`; previously a client's own `scope` replaced the server list, and the device endpoint did not validate scope at all.
  - Dynamic registration only accepts `grant_types` from `registration.allowedGrants` (default `authorization_code` + `refresh_token`), scopes the server advertises, and auth methods from `registration.allowedAuthMethods` (default: every non-mTLS method). Redirect URIs must be `https`, loopback `http`, or a reverse-domain private-use scheme, with no fragment.
  - `?_fromPar=1` no longer bypasses a PAR requirement; `request_uri` must be redeemed with the `client_id` that pushed it, and a request object pushed to PAR is verified at push time.
  - `tls_client_auth` requires a chain the TLS layer verified (`socket.authorized`) and compares the subject DN attribute by attribute.
  - Rotated refresh tokens keep the family's expiry (they previously never expired), rotation is a compare-and-set (a lost race revokes the family), and a narrowed refresh request no longer narrows the successor token.
  - Token exchange checks that the subject token was issued to / for the exchanging client (`client_id`, `aud` or `may_act`), requires the bound key for a DPoP- or certificate-bound subject token, and only exchanges for targets in `tokenExchange.audiences`.
  - Device codes keep their original expiry while polled and are redeemed exactly once.
  - A replayed authorization code revokes the refresh family it produced; introspection requires a confidential client.
  - Client JWKS resolvers are cached per server; with registration enabled, `jwks_uri` hosts on loopback / private / link-local addresses are refused unless `security.allowJwksHost` says otherwise.
  - RP: reserved authorize params (`state`, `nonce`, `redirect_uri`, `scope`, PKCE, …) can no longer be overridden via `params`; api-mode login requires a flow-session secret and every such secret must be ≥ 32 bytes; an OIDC provider must declare an `issuer`; `EMAIL_UNVERIFIED` also fires when a provider omits `email_verified`.
  
  **New**
  
  - `stores.replay` (any `incr(key, ttlMs)` store) and `createRedisReplayStore(redis)` share DPoP / client-assertion / request-object jti replay checks across nodes; `verifyDpopForResource` accepts a `replayStore`.
  - DPoP nonces are stateless; set the same `security.dpop.nonceSecret` (≥ 32 bytes) on every node.
  - `DeviceStore.redeem()` (optional) for atomic device-code redemption; `introspection.allowPublicClients`.
  
  **Migration**
  
  - List every scope a client may receive in the server's `scopes`.
  - If self-registered clients need `client_credentials`, device or token exchange, add them to `registration.allowedGrants`.
  - Replace plain-`http` (non-loopback) or single-word custom-scheme redirect URIs.
  - Add `tokenExchange: { audiences: [...] }` if you exchange tokens for a `resource` / `audience`.
  - On a bare `node:http` listener with `tls_client_auth`, pass `clientCertificateAuthorized: socket.authorized` in the request descriptor.
  - Custom refresh stores: `rotate` should resolve `false` when the token was already rotated (resolving nothing keeps the old behaviour).
  - Behind a load balancer with `dpop.nonce: true`, configure `security.dpop.nonceSecret`; add `stores.replay` for cross-node replay checks.
  - RP: give api-mode login a `secret`, make every flow-session secret ≥ 32 bytes, add an `issuer` to custom OIDC providers, and stop passing reserved keys in `authorize(..., { params })`.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - Remote metadata fetches (JWKS, OAuth token / userinfo / discovery, OIDC end-session discovery) now keep one timeout over the request **and** the response body. Before, the timer stopped once the headers arrived, so an endpoint that stalled the body held the caller indefinitely.
  - Response bodies are size-capped while they stream rather than after they are fully buffered. OIDC end-session discovery is capped at 1 MB and its per-issuer cache keeps at most 100 issuers.
  - jwks: transport failures other than a timeout (DNS, connection reset) now surface as `FETCH_FAILED` instead of a raw `TypeError`.
- 9953042: - When a record is stored again under the same id with a different owner (`userId` / `email`), the previous owner no longer lists it, and per-owner bulk revocation (`revokeAllForUser`, `revokeByEmail`) no longer reaches it.
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [9953042]
  - @exortek/jwe@2.0.0
  - @exortek/jwks@1.1.2
  - @exortek/jwt@2.0.0
  - @exortek/paseto@2.0.0
  - @exortek/jwk@1.0.5
  - @exortek/jws@1.1.0

## 1.1.1

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

- Updated dependencies [89aea87]
- Updated dependencies [89aea87]
  - @exortek/jwe@1.0.2
  - @exortek/jwk@1.0.4
  - @exortek/jwks@1.1.1
  - @exortek/jws@1.0.4
  - @exortek/jwt@1.3.0
  - @exortek/paseto@1.1.0

## 1.1.0

### Minor Changes

- b4dab8a: Let a deployment constrain which hosts the authorization server will fetch a client's `jwks_uri` from.

  A client's `jwks_uri` is client-supplied, and the server fetches it when verifying `private_key_jwt` client assertions
  and JAR request objects. Under dynamic client registration the value is chosen by whoever registered, so the
  destination is worth constraining.

  `createServer` accepts `security.allowJwksHost`, a predicate receiving the hostname and parsed URL; returning `false`
  refuses the URI. `createRemoteJWKS` gains the same hook as `allowHost`. Both are optional and unset by default —
  existing behaviour is unchanged.

  Recommended wherever `registration` is enabled.

### Patch Changes

- 4162651: Document server storage, and correct the modules table.

  The README never mentioned storage, so a reader following it deployed an authorization server on in-memory stores and
  discovered the problem on the second instance. It now covers the Redis-backed stores, which clients they work with,
  and why memory is not a default to run behind a load balancer.

  The modules table also named `mountOAuthLogin` as the fastify export — that function is Express-only; the fastify
  subpath exports `oauthLogin` and `oauthLoginPlugin`. The `./server` row listed three of its exports and omitted the
  rest.

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- 828f4ae: Fix Redis TTL and Lua handling so both supported clients behave the same.

  The internal helper that writes a key with an expiry tried the `ioredis` argument form and fell back only if it threw.
  node-redis does not throw on that form — it accepts the call and stores the key with **no expiry at all**, so the
  fallback never ran and the TTL was silently dropped. Anything given a lifetime through this path never expired on
  node-redis: OAuth 2 authorization codes, PAR request URIs and device codes among them.

  The shared counter behind `challenge` and `magic-link` rate limiting had the same problem in its Lua call, where it
  surfaced as a failure rather than silence, and let the driver's own error escape instead of the package's.

  Both now dispatch on the detected client, and counter failures are reported as the calling package's error type with a
  `code` you can branch on.

- Updated dependencies [8097e69]
- Updated dependencies [925efa8]
- Updated dependencies [b4dab8a]
- Updated dependencies [b72abf8]
- Updated dependencies [b9e0647]
- Updated dependencies [0a94f13]
  - @exortek/jwks@1.1.0
  - @exortek/jwt@1.2.3
  - @exortek/paseto@1.0.1
  - @exortek/jwe@1.0.1
  - @exortek/jwk@1.0.3
  - @exortek/jws@1.0.3

## 1.0.0

### Major Changes

- b33deb0: Initial release. OAuth 2.1 for Node.js 22+ — the relying-party flow and a full authorization server, secure
  by default.

  - `createOAuth` — the relying-party flow (PKCE S256, `state` / `nonce` generated and verified, exact `redirect_uri` +
    RFC 9207 `iss` matching) with 18 provider presets (`./providers/*`: google, github, microsoft, azure, discord,
    facebook, linkedin, spotify, twitch, apple, twitter, okta, gitlab, bitbucket, slack, reddit, amazon, salesforce).
  - Login middleware for Express (`./express`) and Fastify (`./fastify`) — `web` (browser redirect, HMAC-signed or
    JWE-sealed flow-session cookie / store) and `api` (client-held session for mobile / SPA / CLI) modes; every platform
    from the backend.
  - `createServer` — an OAuth 2.1 authorization server (`./server` + `./server/express` / `./server/fastify` adapters):
    authorize / token / revoke / introspect / PAR / device / registration endpoints, RFC 8414 metadata, `jwtIssuer` (RFC
    9068 `at+jwt`, default) + pluggable `pasetoIssuer`.
  - OpenID Connect — an optional `oidc` config turns the server into an OpenID Provider: it issues a signed `id_token`
    (with `nonce`, `auth_time`, and `at_hash`) whenever a request is granted the `openid` scope, and serves an OIDC
    discovery document. Without it the server stays a plain OAuth 2.1 AS and does not advertise `openid-configuration`.
  - Dynamic Client Registration (RFC 7591) — an opt-in `/register` endpoint, initial-access-token gated by default (open
    registration is explicit), that mints and persists a client through the registry.
  - Modern hardening — DPoP (RFC 9449, incl. the nonce challenge), PKCE (RFC 7636), PAR (RFC 9126), resource indicators
    (RFC 8707), RAR (RFC 9396), JAR/JARM (RFC 9101, request objects require `exp` and are single-use), `private_key_jwt`
    / `client_secret_jwt` (RFC 7523), mTLS (RFC 8705), token exchange (RFC 8693), device grant (RFC 8628,
    client-authenticated), and the FAPI 2.0 profile. `verifyDpopForResource` for the resource-server half.
  - In-memory and Redis-backed authorization-server stores behind one contract.
  - Zero non-`@exortek/*` runtime dependencies.
