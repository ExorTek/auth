---
"@exortek/auth": patch
---

Docs: the README quick start runs. It called `password.hash`, `jwt.tokenPair.create`, `otp.totp.generate`, `security.rateLimit(...)` and `ua.isBot`, none of which exist on the namespaces (each namespace is the leaf package's root module), and imported a `fastify` export that no subpath has. It now uses `password.scrypt.hash`, `tokenPair` from `@exortek/auth/jwt/token-pair` with the options it requires, `otp.totp(secret)`, `security.rateLimit.fixed(...)` with a store, `isBot` from `@exortek/auth/ua/bots`, and `securityPlugin` from `@exortek/auth/security/fastify`.
