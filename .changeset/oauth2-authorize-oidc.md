---
'@exortek/oauth2': minor
---

Authorization endpoint and issuer hardening.

- `authenticateUser(req, ctx)` now receives `{ clientId, scope, prompt, maxAge, acrValues, loginHint, idTokenHint }`. For `openid` requests the server enforces `prompt=none` (redirects `login_required` when no user is signed in; combining it with another value is `invalid_request`) and `max_age` (the hook must return `authTime`; a missing or older one redirects `login_required`). The hook may also return `acr`, `amr` and `sid`, which land in the id_token.
- Loopback redirect URIs (`http://127.0.0.1`, `http://[::1]`) match on any port, per RFC 8252 §7.3. `localhost` and every other host still match exactly.
- `jwtIssuer` now rejects an unsupported algorithm, a too-short HMAC secret, or a key of the wrong type when it is constructed, instead of failing on the first token request.
