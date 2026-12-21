---
'@exortek/session': minor
---

Security: atomic rotation on shared stores, token purpose binding, browser-session cookies, and a safer memory store.

- **Rotation is single-use across processes.** Stores may implement an optional `consume(sid, reason)` that resolves `true` for exactly one caller. `rotate()` uses it when present, so two workers rotating one cookie no longer both mint a successor. The Redis store implements it with `SET NX`; a custom store can pass it through. The loser gets `SESSION_NOT_FOUND`.
- **Sealed tokens carry a purpose.** Session tokens are written with `typ: 'sess'` and trusted-device cookies with `typ: 'td'`, and each reader requires its own value, so a trusted-device cookie that carries a `sid` no longer decodes as a session token. **Behaviour change:** session cookies issued by an earlier version have no `typ` and are refused once, so those users sign in again.
- **Only `rememberMe` sessions get a persistent cookie.** `Max-Age` is now emitted only when `rememberMe` is true; other sessions (and impersonation sessions) end with the browser session. Server-side expiry is unchanged, and `rotate()` keeps the cookie kind. **Behaviour change:** apps that relied on every session cookie persisting will see plain logins end when the browser closes.
- **Memory store:** new `maxSessionsPerUser` (default 50) so one account cannot fill the store and evict other users; records are copied in and out so mutating `session.claims` no longer changes a stored session without `update()`.
