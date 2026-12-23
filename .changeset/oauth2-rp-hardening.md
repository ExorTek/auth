---
"@exortek/oauth2": major
---

Harden the relying-party flow and the login adapters: id_token, UserInfo, token and discovery answers are checked where they used to be taken on trust, adapter options that could never work are refused when the adapter is built, and login responses stay out of caches.

**Breaking changes**

- **Breaking:** an id_token without `exp` or `iat`, or with a `typ` other than `JWT`, is refused with `ID_TOKEN_INVALID` (OIDC Core §2).
- **Breaking:** a UserInfo response whose `sub` is missing or differs from the id_token `sub` is refused with `SUB_MISMATCH` (OIDC Core §5.3.2). A response without `sub` used to be merged into the profile.
- **Breaking:** a token response (callback or `refresh`) with a `token_type` other than `Bearer` is refused with `TOKEN_EXCHANGE_FAILED`. A response without `token_type` is still taken as bearer, with a new `TOKEN_TYPE_MISSING` warning at the callback. `refresh` and `revoke` refuse a `200` answer that carries an `error` member, and a JSON array is not a token response.
- **Breaking:** `refresh` verifies an id_token in the answer as at login (signature, `iss`, `aud`, `exp` / `iat`, `at_hash`), without a nonce, and takes `{ sub }` to refuse one for another user with `SUB_MISMATCH`.
- **Breaking:** `discover` and a discovered provider accept an https issuer only (http only on a loopback host), require every endpoint in the document to be https when the issuer is, and take an `allowHost(hostname)` gate that is checked before the first fetch and on every endpoint. The returned document is a copy.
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
