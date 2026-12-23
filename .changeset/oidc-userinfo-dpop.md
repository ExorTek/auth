---
"@exortek/oidc": minor
---

**Breaking for clients that sent a DPoP-bound access token to UserInfo as a Bearer token: such a request is now refused.**

UserInfo read only the `Bearer` scheme and passed the resolver nothing but the token string, so a DPoP-bound access token was answered without any proof, and a client that sent `DPoP <token>` with a proof (RFC 9449 §7.1) was refused.

UserInfo now accepts the `Bearer` and `DPoP` schemes. When the resolver returns `cnf.jkt`, or the token is a JWT that carries one, the token is answered only with the `DPoP` scheme and a valid proof by that key for the UserInfo URL (method, URL, `ath`, replay); otherwise it gets a 401 with a `DPoP` challenge. The `DPoP` scheme with a token that is not DPoP-bound is refused. The resolver receives `{ scheme, req }` as a second argument and should return the token's `cnf`. `userinfo.dpop` takes an optional `replayStore` to share the proof replay check across nodes, and `algs`. CORS preflights allow the `DPoP` header.
