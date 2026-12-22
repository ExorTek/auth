---
'@exortek/oauth2': patch
---

Request object replay and claim checks (RFC 9101 §10.8).

- A request object `jti` is now single-use per client instead of server-wide, so one client can no longer use up another's. It shares the client assertion namespace: a `jti` spent by one cannot be spent by the other. A client that reuses one `jti` for both JWTs of a PAR request is now refused.
- A request object whose `sub` is the `client_id` is refused.
- A request object pushed to `/par`, or any request object under `security.fapi`, must carry `jti`.
