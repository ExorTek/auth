---
"@exortek/oauth2": major
---

Harden the authorization server: revocation reaches every token of a family, configuration and protocol inputs that used to be accepted silently are refused, and the in-memory limits hold against one busy caller.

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
