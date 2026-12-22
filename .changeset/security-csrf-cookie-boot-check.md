---
'@exortek/security': minor
---

The CSRF middleware now validates `cookieName` and `cookieOptions` when it is constructed. Bad values (unknown `sameSite`, `sameSite: 'none'` without `secure`, a broken `__Host-` requirement, unsafe `domain` or `path` characters, an invalid `expires`) throw `SecurityError` with `INVALID_ARGUMENT` at boot instead of on the first request. The Fastify plugins apply the same rules, so a value that only `@fastify/cookie` accepted, such as `sameSite: 'Strict'`, is now refused: use lowercase `'strict'`.
