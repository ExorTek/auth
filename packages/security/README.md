# @exortek/security

> Framework-agnostic defensive HTTP layer for Node.js 22+ — built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/security.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/security)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/security.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/security)](https://packagephobia.com/result?p=@exortek/security)
[![types](https://img.shields.io/badge/types-included-3178C6)](./dist/index.d.ts)
[![license](https://img.shields.io/npm/l/@exortek/security.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

CSRF, rate limiting, helmet-style headers, CORS, safe redirects, and 17 focused defensive helpers — one install replaces
`helmet` + `csrf-csrf` + `express-rate-limit` + `express-slow-down` + `cors` + `hpp` + `express-mongo-sanitize`. Adapters
for **Fastify** and **Express**.

📖 **Docs:** [**auth.memet.dev/security**](https://auth.memet.dev/security)

## Why

The defensive middleware most Node apps need is scattered across a dozen packages with mismatched APIs, drifting
maintainers, and subtle gaps (helmet has no CSP nonce helper, `csurf` was archived, `express- rate-limit`'s Redis story
is external). `@exortek/security` ships them once, correctly, framework-agnostically:

- **One API surface.** `csrf`, `rateLimit`, `headers`, `cors`, `safeRedirect` + 17 helpers — all pure functions. The
  framework adapters are a thin layer of glue on top.
- **Framework-agnostic.** Fastify and Express, each with a bundle (`securityMiddleware`) **and** per-concern middleware so
  you can pick just CORS or just rate-limit if that's what you need. Adding a fifth framework is one file — build an
  `AdapterContext` (see `src/middleware/core.js`) and wire it to `runHeaders` / `runCors` / `runRateLimit` / `runCsrf`.
- **Small footprint.** Runtime touches `node:crypto` and `node:path` — zero npm dependencies. Every framework itself is
  an **optional peer**.
- **JSDoc → `.d.ts`.** Pure JavaScript source, TypeScript types emitted at build. IDE hints without a `.ts` in sight.

## Install

```bash
npm  install @exortek/security
yarn add     @exortek/security
pnpm add     @exortek/security
```

Requires **Node.js 22.10 or newer**.

## Quick start

```js
import Fastify from 'fastify';
import { securityPlugin } from '@exortek/security/fastify';
import { rateLimit } from '@exortek/security';

const app = Fastify();
await app.register(securityPlugin, {
  headers: {}, // secure defaults
  cors: { origin: ['https://app.example.com'], credentials: true },
  csrf: { secret: process.env.CSRF_SECRET }, // ≥ 32 bytes
  rateLimit: {
    limiter: rateLimit.sliding({
      requests: 100,
      window: '1m',
      store: rateLimit.stores.memory(),
    }),
  },
});
```

CSRF on Fastify does not need `@fastify/cookie`; if you register it, the cookie goes through `reply.setCookie`.

Same shape works on Express (`securityMiddleware`) — see the docs, or the runnable demo servers at
[`examples/express-server.js`](./examples/express-server.js) and
[`examples/fastify-server.js`](./examples/fastify-server.js).

### Same-origin requests and `corsMiddleware`

Browsers send `Origin` on same-origin `POST` / `fetch` too. `corsMiddleware`, `corsPlugin` and the bundles let a request
whose `Origin` equals its own origin pass through without CORS headers, so you do not need to allowlist your own URL.

The own origin comes from the framework's scheme and `Host`. `X-Forwarded-Proto` / `X-Forwarded-Host` count only when you
enable trust proxy (Express `app.set('trust proxy', …)`, Fastify `trustProxy`). Behind a TLS-terminating proxy without
it, the app sees `http://` while the browser sends `https://`, and the request is judged by the allowlist. The low-level
`cors()` function never sees the host, so it applies the allowlist only.

### Header defaults

`headers()` sends `X-Frame-Options: DENY` with CSP `frame-ancestors 'none'`, and no `Cross-Origin-Embedder-Policy`. Opt
in to what you need:

```js
headers({
  crossOriginEmbedderPolicy: true, // require-corp
  contentSecurityPolicy: { directives: { frameAncestors: ["'self'"] } }, // same-origin framing needs both
  frameguard: 'SAMEORIGIN',
});
```

### CSRF cookie and `SameSite`

The CSRF cookie defaults to `SameSite=Strict`. A cross-site top-level navigation, such as a link from an email or
another site, then arrives without the cookie. The middleware mints a new token, and forms already open in other tabs
fail on submit. The signed token is the CSRF defence, so if your app hits this, relax the cookie:

```js
csrfMiddleware({
  secret: process.env.CSRF_SECRET,
  cookieOptions: { sameSite: 'lax' }, // bundle: csrf: { secret, cookieOptions }
});
```

### `fetchMetadata`

`csrfMiddleware({ secret, fetchMetadata: true })` decides unsafe requests by `Sec-Fetch-Site` when the browser sends
it: `same-origin` and `none` pass without a token, `cross-site` is refused. `same-site`, or no header, needs the token.
Do not enable it on routes another site must `POST` to, such as an OAuth `form_post` callback.

### Session-bound tokens

`csrfMiddleware({ secret, mode: 'session', getSessionId: req => req.session?.id })` derives the token from the session id,
so there is no CSRF cookie. Register the session middleware first; `getSessionId` is synchronous.

`@exortek/session` ships its own session-bound helpers (`deriveCsrfToken` / `verifyCsrfToken`). The two token formats are
**not interchangeable**: verify a token with the package that made it.

### `originHosts`

`cors({ originHosts: ['app.example.com', '*.preview.example.com'] })` matches the hostname of the parsed `Origin`
(`https` only, any port; `*.` does not match the apex). It adds to `origin`, and is the whole allowlist when `origin` is
omitted.

## Modules

| Module                           | Purpose                                                                                                                                                                                                                                                              |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`csrf`](./src/csrf)             | signed / unsigned / session-bound CSRF tokens                                                                                                                                                                                                                        |
| [`rate-limit`](./src/rate-limit) | fixed / sliding / token-bucket / leaky-bucket + `multi` + `withBan` — over memory / Redis / custom stores                                                                                                                                                            |
| [`headers`](./src/headers)       | CSP (+ nonce), HSTS, COOP/COEP/CORP, Referrer, Permissions, frameguard, noSniff, XSS-Protection                                                                                                                                                                      |
| [`cors`](./src/cors)             | origin allowlist with preflight handling and async predicates                                                                                                                                                                                                        |
| [`redirect`](./src/redirect)     | open-redirect guard (`safeRedirect` / `createSafeRedirect`) + `extractReturnUrl` + `isSameOrigin`                                                                                                                                                                                                            |
| [`helpers`](./src/helpers)       | `getClientIp` · `bearer` · `checkOrigin` · `webhookVerify` · `webhookVerifyStripe` · `sanitizeBody` · `sanitizeParams` · `safeJoin` · `sanitizeFilename` · `freezePrototypes` · `timeout` · `bodyLimit` · `honeypot` · `slowDown` · `safeJsonParse` · `constantTimeEqual` · `parseCspReport` |
| middleware                       | `fastify` · `express` — each with `securityMiddleware` bundle **or** per-concern middleware                                                                                                                                                                          |

`tokenBucket` and `leakyBucket` have the same admission behaviour: both allow a burst of up to `capacity` requests, then
the refill (leak) rate. Neither queues or delays requests.

## Import styles

```js
// 1. Named at the top level — most ergonomic
import { cors, headers, safeRedirect, rateLimit } from '@exortek/security';

// 2. Named from a subpath — smallest bundle
import { cors } from '@exortek/security/cors';
import { rateLimit } from '@exortek/security/rate-limit';
import { safeRedirect } from '@exortek/security/redirect';

// 3. Framework middleware — one line for the whole stack
import { securityPlugin } from '@exortek/security/fastify';
import { securityMiddleware } from '@exortek/security/express';
```

## Error handling

Every recoverable failure throws `SecurityError` with a stable `ErrorCode`. Branch on the code, never on the message.

```js
import { SecurityError, ErrorCode, csrf } from '@exortek/security';

try {
  csrf.generate('too-short');
} catch (err) {
  if (!(err instanceof SecurityError)) throw err;
  if (err.code === ErrorCode.INVALID_ARGUMENT) {
    /* config bug */
  }
}
```

Codes: `INVALID_ARGUMENT`, `PATH_TRAVERSAL`, `BODY_TOO_LARGE`, `REQUEST_TIMEOUT`, `STORE_ERROR` (a Redis rate-limit command failed; `500`, driver error on `err.cause`).

## Highlights

- **CSRF that just works.** Signed double-submit by default — HMAC-based, timing-safe. Also session-bound (no
  per-request storage) and unsigned modes.
- **`rateLimit.multi(...)` + `withBan(...)`.** Layer 100/min AND 1000/hour AND after-5-denials-ban-for-1h without
  writing custom logic.
- **Bounded memory store.** LRU eviction that never drops a key that is holding a caller back: active `withBan` bans,
  counters past their limit and exhausted buckets are kept. If only those remain, the new key is refused (`STORE_FULL`,
  answered as `429` by the middleware). A flood of junk keys cannot lift a victim's throttle.
- **Custom keys and denial hooks.** `rateLimit.keyGenerator` may be async (`async (req) => apiKeyId(req)`); a key
  that resolves empty falls back to `onMissingKey` (`'shared'` bucket by default, or `'deny'`), never unlimited.
  `rateLimit.onDenied(req, res, result)` runs on every denial and the request ends afterwards: if it sent no response,
  the default `429` goes out. Return exactly `false` to let the request continue (log-only / shadow mode).
- **Store outages.** When the limiter's store fails, both adapters answer `503 { error: 'RateLimitUnavailable' }` with
  `Retry-After: 5` and no driver text; `rateLimit.onStoreError: 'allow'` (or a function) lets requests through instead,
  and `onError(err, req)` gets the error for logging.
- **Standard rate-limit headers.** `headers: 'draft-8'` sends `RateLimit` / `RateLimit-Policy` structured fields
  (draft-ietf-httpapi-ratelimit-headers-08); `'draft'` keeps the draft-06 `RateLimit-*` names; the default stays
  `X-RateLimit-*`.
- **`rateLimit.presets.login({ store })`.** 5 attempts per 15 minutes, sliding window.
- **Namespaced limiters.** Storage keys carry a namespace derived from the algorithm and its parameters (or your
  `name`), so limiters sharing a store do not share counters. `slowDown` follows the same rule; `name: false` keeps
  its unprefixed keys.
- **Async CORS predicates.** `origin: async (o) => db.hasOrigin(o)` — `check()` stays sync for static allowlists,
  becomes async only when it needs to.
- **`safeRedirect(next, { allowedHosts })`.** Catches every classic open-redirect vector: `//evil.com`, `javascript:`,
  `data:`, userinfo tricks, backslash tricks, protocol-relative, control chars.
- **`createSafeRedirect(options)`.** The same guard with the options validated and copied once, so a bad
  configuration fails at boot: `const redirect = createSafeRedirect({ allowedHosts })`, then
  `res.redirect(redirect(req.query.next).url)`. A second argument replaces single options for one call; never build it
  from request data.
- **`safeJsonParse(body)`.** JSON parse that refuses `__proto__` payloads — closes the prototype-pollution door at the
  request boundary. Pair with `freezePrototypes({ exclude: ['Date', 'RegExp'] })` for global defence without breaking
  polyfills.
- **`webhookVerifyStripe(payload, header, secret, { tolerance })`.** Parses Stripe's `t=<ts>,v1=<hex>` envelope,
  verifies the HMAC-SHA-256 over `${t}.${payload}`, and rejects timestamps outside `|now − t| ≤ tolerance` (default
  300s). Supports secret rotation (`secret: [newest, ...older]`) and multiple `v1=<hex>` candidates in one header.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
