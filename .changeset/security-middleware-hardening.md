---
"@exortek/security": major
---

Rate limiting, CSRF, CORS, redirect and header hardening.

- **Breaking:** a rate-limit store outage is answered with `503 { error: 'RateLimitUnavailable' }` and `Retry-After: 5`, without the driver's error text, where the middleware used to rethrow (a 500 from the app's error handler). `rateLimit.onStoreError` (`'deny'` by default, `'allow'`, or `(err, req) => …`) chooses, and `rateLimit.onError(err, req)` receives the original error.
- **Breaking:** the CSRF cookie is issued when the handler calls `req.csrfToken()`, no longer on every safe request. Every response that carries a token gets `Cache-Control: private, no-store`, set again as the response is sent, so a handler can no longer replace it with a public policy. `csrf.eager: true` keeps the previous behaviour.
- **Breaking:** the CSRF cookie defaults to `SameSite=Lax`. With `Strict`, a link from another site opened a page without the cookie, which minted a new token and broke forms open in other tabs. `cookieOptions: { sameSite: 'strict' }` keeps the previous value.
- **Breaking:** on Fastify, a rate limit with a `keyGenerator` runs in `preHandler`, after the body is parsed and the session is loaded; it ran in `onRequest`, where such a key was always empty and every client shared one bucket. `rateLimit.hook` overrides the choice, and the first request that falls into the shared bucket emits a warning.
- **Breaking:** `withBan()` bans are kept apart per limiter. `multi()` has a namespace (its `name`, else its layers' namespaces joined with `+`), derived namespaces name the algorithm, and `withBan()` throws `INVALID_ARGUMENT` when the wrapped limiter has no namespace and no `name` is given. Counters and bans of limiters without an explicit `name` reset once on upgrade, because their key names change.
- **Breaking:** the memory store keeps a counter from eviction once it reaches its limit (it was past it), and always keeps `withBan()`'s violation counter and `slowDown()`'s counter past `delayAfter`, so a full store refuses new keys with `STORE_FULL` sooner. `multi({ sequential: true })` checks the layers in order and stops at the first denial.
- **Breaking:** with `credentials: true`, a CORS policy that admits every origin (a catch-all regex, a sync function, an `originHosts` wildcard over a top-level domain) throws at construction. `'*'` means any origin and throws with credentials. `'null'` and patterns that do not start with `^https://` warn.
- **Breaking:** `safeRedirect` / `createSafeRedirect` check `allowedHosts` when read: an entry must be a host name or `*.` followed by one with at least two labels, else it throws `INVALID_ARGUMENT`; a wildcard over a registry suffix (`*.co.uk`) warns. `allowedSchemes` must be an array and options an object.
- **Breaking:** `getClientIp({ trustProxy })` reads addresses, CIDR ranges and Express's `loopback` / `linklocal` / `uniquelocal` names, compared as addresses; an entry that is none of these throws `INVALID_ARGUMENT` where it was ignored. CIDR ranges matched nothing before, so every client got the proxy's address.
- **Breaking:** a CSP directive given in its wire spelling (`'script-src'`) replaces or removes the default; giving both spellings of one directive throws.
- **Breaking:** CORS header lists, rate-limit header names, `keyGenerator`, `onDenied`, `slowDown`'s `maxDelayMs` and `growth` are checked when the middleware or limiter is built and throw `INVALID_ARGUMENT`, where they failed every request.
- **Behaviour change:** `sanitizeFilename` normalises to NFC, removes bidi overrides and isolates, zero-width characters, the BOM, DEL and C1 controls, and trims leading whitespace, so `weird<U+202E>gnp.exe` can no longer show as `weirdexe.png`.
- **Behaviour change:** the default rate-limit key and `ipKey` unwrap IPv4 written inside IPv6 in hex (`::ffff:cb00:7107`) and NAT64 (`64:ff9b::/96`) addresses; such clients shared one `/64` key.
- `tokenBucket` and `leakyBucket` spend a token in one store call through an optional `takeToken()`, implemented by the memory and Redis stores. Under more than 32 concurrent checks on one key they denied requests with tokens to spare. Stores with only `compareAndSet` keep a loop bounded by time.
- The sliding limiter's `retryAfter`, `reset` and `Retry-After` name the moment the next request is admitted; a client that waited as told was denied again, and under `withBan()` banned.
- In CSRF session mode, a `getSessionId` that throws for a logged-out visitor counts as no session (403) instead of failing the request with a 500.
- `safeRedirect` checks encoded `/` and `\` in the path only; a return URL with `%2F` in its query string no longer falls back.
- New: `reset({ key })` on every limiter, `multi()` and `withBan()`, and `refund({ key })` on fixed and sliding (and `multi()` / `withBan()` over them), to forget a key after a correct password or give back one hit.
- New: `rateLimit.skip(req)` lets a request through without counting it.
- New: `rateLimit.stores.redis(client, { dialect: 'ioredis' | 'node-redis' })` for a client wrapper the store cannot recognise.
- The Redis store's `read()` returns a bucket's state, as `get()` does, instead of `null`; the sliding limiter sends its two reads together; the Fastify CSRF plugins declare `request.csrfToken`.
