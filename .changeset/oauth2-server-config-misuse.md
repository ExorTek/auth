---
"@exortek/oauth2": major
---

Refuse a JARM configuration that cannot sign, and name the missing body parser.

- **Breaking:** `createServer({ jarm })` with a `jarm` value that is not an object carrying `signingKey` throws `INVALID_ARGUMENT`. It used to be dropped silently, so a server configured with `jarm: { alg: 'ES256' }` neither advertised nor signed JARM responses. Pass `jarm: { signingKey, alg }`.
- When an adapter hands the token or registration endpoint no body at all, the error description now says so: `missing grant_type (the request has no parsed body: mount a body parser, …)` instead of only `missing grant_type`. The usual cause is an Express app without `express.urlencoded()` (or `express.json()` for `/register`). The error code and status are unchanged.
