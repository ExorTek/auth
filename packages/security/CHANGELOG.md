# @exortek/security

## 3.1.0

### Minor Changes

- 73ae91b: `getClientIp` now emits a one-time process warning (`EXORTEK_SECURITY_TRUST_PROXY_TRUE`) when called with `trustProxy: true` and no `proxyCount`, recommending an explicit IP/CIDR list in `trustProxy` or a hop count in `proxyCount`.

### Patch Changes

- 27ff432: Reduce per-request and sweep hot-path overhead: read mTLS peer certificates lazily via `getPeerX509Certificate()`, build the `metadataDocument()` once and hand each caller a copy, and sweep in-memory bounded maps incrementally.

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/security/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 32f044f: Argument and config errors are now all `SecurityError` with `INVALID_ARGUMENT`. `cspNonce()` with a bad size threw a `TypeError` before, as did the memory rate-limit store options. Code that catches `TypeError` for these must switch to `SecurityError`.

  `rateLimit.stores.custom` now forwards the `{ limit }` hint of `incr` and the `{ protect }` hint of `compareAndSet` to your implementation, as it already did for `set` and `decr`.
- 12fabd8: Two default security headers changed. This affects `headers()`, `headersMiddleware`, `headersPlugin` and the `securityMiddleware` / `securityPlugin` bundles.

  - **`Cross-Origin-Embedder-Policy` is no longer sent by default.** `require-corp` blocks cross-origin images, scripts and iframes that do not opt in. Restore it with `crossOriginEmbedderPolicy: true`.
  - **The default CSP `frame-ancestors` is now `'none'`** (was `'self'`), matching the default `X-Frame-Options: DENY`. Modern browsers follow `frame-ancestors`, so same-origin framing, which the old defaults allowed, is now blocked. Restore it with `contentSecurityPolicy: { directives: { frameAncestors: ["'self'"] } }` and `frameguard: 'SAMEORIGIN'`.

  If you already pass `frameguard: 'SAMEORIGIN'` or `frameguard: false` to allow framing, set `frameAncestors` too: the CSP default now blocks it on its own.
- b1b5549: `safeRedirect` accepts only `https` absolute URLs by default. Before, the default was `['http', 'https']`, so `http://app.example.com/` passed for an allowlisted host and downgraded the user to cleartext. To keep the old behaviour, pass `allowedSchemes: ['http', 'https']`.
- 3bd8662: Security: limiters that share a store no longer share counters.

  Storage keys were `f:<key>:<bucket>`, `s:...`, `tb:<key>` and `lb:<key>`, with nothing naming the limiter, so one limiter's traffic consumed another's budget and a generous token bucket refilled a strict one. Keys now include a namespace: the new `name` option, or by default one derived from the algorithm and its parameters. `withBan` scopes its ban keys to the wrapped limiter, or to its own `name`.

  **Behaviour change:** stored key names change, so existing counters (and Redis keys) reset once on upgrade. Two limiters with identical settings on one store still share state unless you give them different names. Pass `name: false` to keep the old unprefixed keys.
- 401babb: CORS and `checkOrigin` regex allowlists are linted for more than a missing `$`: a one-time process warning (`EXORTEK_SECURITY_UNANCHORED_ORIGIN_START`) now fires for a pattern with no `^` (a pattern that starts with a literal `\.` is still treated as a deliberate subdomain match), and `EXORTEK_SECURITY_UNESCAPED_DOT_ORIGIN` for an unescaped `.` in a host name, so `/example\.com$/` (matches `https://evilexample.com`) and `/^https:\/\/app.example\.com$/` (matches `https://appxexample.com`) no longer pass silently.

  **Behaviour change.** `cors({ credentials: true, origin: fn })` throws `INVALID_ARGUMENT` when the synchronous `origin` function accepts an origin nobody could have configured (probed once at construction), because that is reflect-any-origin with cookies. Async predicates are not probed.
- 3bd8662: Security: rate-limit callbacks can no longer fail open.

  - `keyGenerator` is awaited, and may return a Promise. It used to be called synchronously, so an async lookup (API key to tenant) was read as a missing key and every client shared one bucket.
  - A denial now ends the request in the Express and Fastify adapters. A custom `onDenied` that wrote the response and returned nothing used to let the rate-limited handler run anyway (password checks, OTP sends, writes). If `onDenied` sends nothing, the default `429` is sent. **Behaviour change:** return exactly `false` from `onDenied` to let the request continue, for log-only setups.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.
- 092df28: Rate limiting, CSRF, CORS, redirect and header hardening.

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
- c7599f3: Rate-limit Redis store: supported clients and validated replies.

  **Breaking changes**

  - **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
  - **Breaking:** the Redis rate-limit store refuses a reply that is not `[count >= 1, ttl]` with `STORE_ERROR`. A malformed reply used to read as count 0, which is under every limit.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.

### Minor Changes

- fe9b131: Add `createSafeRedirect(options)`. It validates and copies the redirect options once and returns `(target, overrides?) => result`, with the same checks and results as `safeRedirect`. An override replaces that option for one call; an `undefined` or `null` override keeps the configured value. `safeRedirect` behaves as before.
- 6afae92: `cors` accepts `originHosts`: hostnames (or `*.hostname`) matched against the parsed `Origin`, `https` only, any port.
  It adds to `origin`, and is the whole allowlist when `origin` is omitted.
- c320c57: CSRF middleware accepts `fetchMetadata: true`. Unsafe requests with `Sec-Fetch-Site: same-origin` or `none` then pass
  without a token, `cross-site` ones are refused, and all others are checked against the token as before. Off by default.
- c320c57: CSRF middleware accepts `mode: 'session'` with `getSessionId(req)`: the token is derived from the session id
  (`generateForSession`), no CSRF cookie is set, and Fastify does not need `@fastify/cookie` in that mode.
- 132fcef: The Fastify adapter no longer requires `@fastify/cookie` for CSRF. Without the plugin it reads the `Cookie` header and
  appends its own `Set-Cookie`; with the plugin registered nothing changes. `@fastify/cookie`, `ioredis` and `redis` are now
  declared as optional peer dependencies.
- 8f6915a: Rate-limit middleware accepts `headers: 'draft-8'`, which sends the `RateLimit` and `RateLimit-Policy` structured fields
  of draft-ietf-httpapi-ratelimit-headers-08. The default headers are unchanged.

  New `rateLimit.presets.login({ store })`: a sliding-window limiter for password and one-time-code endpoints, 5 attempts
  per 15 minutes; `requests`, `window` and `name` can be overridden.
- 3bd8662: Security: the memory rate-limit store no longer lets a flood of new keys lift an existing throttle.

  Previously, when `maxKeys` was reached the store evicted the least-recently-used key whatever it held, so an attacker creating thousands of junk keys (usernames, or IPv6 /64 buckets from a /48) reset the counter or ended the `withBan` ban that was throttling a victim key. The store now keeps every key that is holding a caller back: an active ban, a counter past its limit, and an exhausted token or leaky bucket. Everything else is still evicted least-recently-used. If only protected keys remain, the new key is refused with a `StoreFullError` (`code: 'STORE_FULL'`) and the Express and Fastify middleware answer `429` for that client.

  A counter that is still under its limit can be evicted; for attacker-chosen keys at scale, use the Redis store. Custom stores may receive an optional trailing hint argument on `incr`, `set` and `compareAndSet` and can ignore it.
- 12fabd8: `corsMiddleware`, `corsPlugin` and the `securityMiddleware` / `securityPlugin` bundles no longer answer `403` to same-origin requests. Browsers send `Origin` on same-origin `POST` / `fetch`, so an app had to allowlist its own URL. A request whose `Origin` equals its own origin now passes through without `Access-Control-*` headers, only `Vary: Origin`. This also applies when `origin: false` is configured.

  The own origin is built from the framework's scheme and `Host`; `X-Forwarded-*` is used only when the framework's trust-proxy setting allows it. The low-level `cors()` function is unchanged.
- a3469ae: The CSRF middleware now validates `cookieName` and `cookieOptions` when it is constructed. Bad values (unknown `sameSite`, `sameSite: 'none'` without `secure`, a broken `__Host-` requirement, unsafe `domain` or `path` characters, an invalid `expires`) throw `SecurityError` with `INVALID_ARGUMENT` at boot instead of on the first request. The Fastify plugins apply the same rules, so a value that only `@fastify/cookie` accepted, such as `sameSite: 'Strict'`, is now refused: use lowercase `'strict'`.
- 1b4c418: New `ErrorCode.STORE_ERROR` (500). Redis rate-limit store: a failing Redis command is now `SecurityError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error. The limiter still fails the check; it does not let the request through.
- 452df30: `extractReturnUrl` no longer reads the `redirect_uri` query parameter by default. It is an OAuth protocol parameter, and treating it as a post-login return URL mixed the two flows. The default list is now `['next', 'return_to', 'returnTo', 'redirect']`. If you relied on `redirect_uri`, pass it back explicitly: `extractReturnUrl(req, { queryParams: ['next', 'redirect_uri'] })`. Without it the call now returns `undefined` for such requests, so your fallback URL applies. Pipe the result through `safeRedirect` as before.
- 99f9e40: `slowDown` store keys now carry a namespace, like the rate limiters: `sd:<namespace>:<key>:<bucket>` instead of `sd:<key>:<bucket>`. By default the namespace is derived from `delayAfter`, `window`, `delayMs`, `maxDelayMs` and `growth`, so two throttles with different settings on one store no longer count each other's requests. A new `name` option pins it.

  Because the key shape changes, counters already in a shared store (Redis or custom) restart once after the upgrade. To keep the old keys, pass `name: false`.
- 6358439: `req.csrfToken()` now returns the CSRF cookie the request already carries when its HMAC verifies, and sets no new `Set-Cookie`, so rendering a second page no longer invalidates forms open in other tabs. A missing or invalid cookie still gets a fresh token, and the cookie keeps `SameSite=Strict`.

  The `'draft'` rate-limit header preset now follows draft-ietf-httpapi-ratelimit-headers-06: it sends `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset` as seconds until the window resets. Before, `RateLimit-Reset` was an epoch timestamp and no limit was sent. Clients that parsed the old epoch value from the `'draft'` preset must switch to delta-seconds. The `'legacy'` preset and custom header objects are unchanged; a custom object can opt into a limit header with `limit`.

  Limiter results gain optional `limit` and `window` (seconds) fields, reported by `fixed`, `sliding`, `tokenBucket`, `leakyBucket` and `multi`.

### Patch Changes

- 50001e9: Fastify: when a rate-limit `onDenied` callback sends its own response, the adapter no longer sends the default 429 on top of it. It took the response as unsent while an `onSend` hook was still holding it, sent a second time, and the two sends raced; with a slow `onSend` hook the loser threw outside any promise chain and the process exited on the first client over its limit. The adapter now records a send as soon as it starts.
- 50001e9: Fastify: a request refused by `csrfPlugin`, `rateLimitPlugin`, `corsPlugin` or `securityPlugin` now stops there. The hooks sent the 403 / 429 but did not return the reply, so Fastify went on to the route handler whenever an `onSend` hook (a session save, compression, an audit write) was still holding the response. The client saw the refusal while the handler ran: a cross-site POST without a CSRF token changed state, a client over its rate limit reached the limited handler, and a refused cross-origin request executed. Upgrade if you use the Fastify plugins.
- fe9b131: `safeRedirect` and `createSafeRedirect` now refuse a `defaultTo` that can send the browser to another site, and throw `INVALID_ARGUMENT`: protocol-relative values (`//evil.com`, or `/..//evil.com` once dot segments resolve) and values containing backslashes, whitespace or control characters. Before, only the leading `/` was checked, so such a fallback turned every rejected input into an off-site redirect. Percent-encode spaces if your fallback path has any.
- fe9b131: The published type declarations are now checked against the JavaScript sources. Several parameters that were typed `any` (the Express middleware factories, `memoryStore` options and methods, internal stores) now carry their real types, so TypeScript users may see errors where they passed a wrong shape. Runtime behaviour is unchanged.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 5d72043: Correct the `leakyBucket` documentation. It never refused bursts: `leakyBucket` and `tokenBucket` have the same admission
  behaviour, a burst of up to `capacity` requests and then the steady rate. Behaviour and stored state are unchanged.
- 1373585: The rate-limit Redis store now picks the `EVAL` calling form the same way the other Redis stores do, so a wrapped ioredis
  client without `defineCommand` is called correctly. Fractional TTLs are rounded up to whole milliseconds, and a client no
  longer needs a `get` method.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 1e6e77c: CSRF middleware (express and fastify) now adds `Cache-Control: private, no-store` to any response that sets the CSRF cookie, so a shared cache cannot replay one visitor's token to another. A `Cache-Control` the app already set is left untouched.
- 02df338: The CSRF cookie name warning now matches the `__Host-` prefix case-insensitively, as browsers do. A name such as `__host-csrf` no longer warns.
- a560822: The CSRF middleware accepts a `Uint8Array` secret, as `csrf.generate` already did.
- 7e31bba: `fixed` rate limiting now reports `reset` and `Retry-After` at the window boundary, where the budget actually returns. Before, they could overstate the wait by up to one window.
- 1e6e77c: `headers()` now validates what it serialises. CSP directive names must match `/^[a-z][a-z0-9-]*$/` once kebab-cased, and CSP source values and static header values (`referrerPolicy`, `coop`, and the rest) must not contain control characters (CR, LF, NUL, DEL, tab). CSP source values still reject `;` and `,`.

  Behaviour change: malformed input that was previously accepted (a CR in a CSP value, a bad directive name, a control character in a static header value) now fails closed with `SecurityError` / `INVALID_ARGUMENT` at build time. Valid configurations and all presets are unaffected.
- 02df338: `headers()` now rejects configuration it cannot send, with `INVALID_ARGUMENT` at construction:

  - Permissions-Policy feature names must match `/^[a-z][a-z0-9-]*$/` once kebab-cased. Origins must be non-empty strings of visible ASCII without quotes, backslashes, commas or semicolons. Pass origins unquoted; the builder adds the quotes.
  - Static header values and CSP source values must be printable ASCII. Use the punycode form for internationalised host names.

  Most of these previously booted and then failed every response with `ERR_INVALID_CHAR`, or emitted a broken header.
- 1b4c418: Rate-limit memory store: a bad `maxKeys` or `sweepMs` now throws `SecurityError` `INVALID_ARGUMENT` instead of a `TypeError`.
- 02df338: The CSRF cookie accepts `cookieOptions.partitioned: true` (CHIPS). The Express adapter silently dropped it before. `partitioned` with `secure: false` now throws `INVALID_ARGUMENT` at boot.
- b1b5549: `safeRedirect` rejects absolute URLs whose hostname is not a valid DNS name or IP literal, with reason `host`. The URL parser accepts `*`, `_` and a trailing dot in hostnames, so `https://*.example.com/` used to match the `*.example.com` allowlist entry.
- b1b5549: `safeRedirect` normalises relative paths before accepting them. Paths whose dot segments resolve to a protocol-relative URL (`/..//evil.com`) are rejected as `protocol-relative`, and paths with an encoded `/` or `\` (`%2f`, `%5c`) are rejected as `illegal-chars`. Accepted paths are returned with dot segments resolved.
- 7e31bba: The memory store no longer evicts a throttled `sliding` key when `maxKeys` is reached, which let that caller through again. `sliding` now passes a `{ protect: true }` hint to the store's `decr` (or `set`) when it rejects a request; custom stores may ignore it.
- 3895eee: Sliding rate limit: the memory store no longer evicts the previous-window bucket of a throttled key, which let the caller through early under key pressure. `sliding` now names that bucket in a `protectKey` hint on its rollback; custom stores that evict keys may honour it.
- e47da1e: `slowDown` now reports `reset` as the end of the current window, when the count actually restarts, instead of the store entry's expiry, which could be up to a full window later.
- a560822: `rateLimit.withBan` now rejects a store without `get`, `incr` and `set` at construction instead of failing on the first denial. Invalid limiter, store and key errors share one wording.
- ca3e7e9: Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
- 0a2f6e7: Duration options with an unknown unit (for example `'5 parsecs'`) are now rejected by config validation instead of by the later parse step. The error class and code (`INVALID_ARGUMENT`) are unchanged; the message differs. The validation regex is also no longer quadratic on long whitespace input.
- d49a698: `Vary` is merged instead of replaced. The CORS layer of the Express and Fastify adapters and the `ua` Fastify plugin (and the `ua` Express middleware on a response without `appendHeader`) wrote `Vary` with a plain set, which dropped what an earlier middleware had added (`Accept-Encoding`, `Origin`, client hints). With both plugins registered a credentialed, origin-specific CORS response could leave without `Vary: Origin`, letting a shared cache serve one origin's response to another. Tokens are now unioned case-insensitively (`*` wins) on allowed, denied and preflight responses.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 2.0.0

### Major Changes

- 7264d17: Rate-limit, proxy-trust and origin hardening.
  
  **Security fixes**
  
  - The Redis rate-limit store's `set()` dropped its TTL on node-redis, so `withBan` bans were never enforced there; it now dispatches per driver.
  - `getClientIp` follows Express `trust proxy` semantics: the chain is `[socket peer, ...X-Forwarded-For right-to-left]` across every header line, `proxyCount: N` means `trust proxy: N` (it was one hop off), IPv4-mapped IPv6 is folded, `proxyCount` must be a non-negative integer, and `X-Real-IP` is read only when named in `headers`.
  - Rate-limit middleware fails closed: a request with no derivable key shares one bucket (`onMissingKey: 'shared'`, default) or is refused (`'deny'`) instead of skipping the limit; IPv6 clients are keyed by their `/64` (`ipv6Subnet`); the never-read `trustProxy` option now throws.
  - `webhookVerify` / `webhookVerifyStripe` reject an empty Buffer secret.
  - `isSameOrigin` never treats opaque origins (`'null'`) as equal.
  - CORS / `checkOrigin` RegExp patterns are stateless (`g` / `y` ignored), an un-anchored pattern warns once, and a CORS denial carries `Vary: Origin`.
  - Fastify CSRF runs in `preHandler`, so a body form-field token is actually read.
  - Token / leaky buckets no longer rewrite state on a denial (polling every millisecond inflated the refill ~1.6×).
  - `sanitizeParams` drops `__proto__` / `constructor` / `prototype` keys.
  - The CSRF middleware warns when the cookie name lacks the `__Host-` prefix.
  
  **Migration**
  
  - `getClientIp(req, { proxyCount })`: add 1 to keep the old behaviour, or better, set it to the number of proxies in front of Node (Express semantics).
  - If you relied on `X-Real-IP`, pass `headers: ['x-real-ip']` explicitly (only behind a proxy that overwrites it).
  - Remove `rateLimit.trustProxy` from middleware options and configure trust proxy on the framework.
  - Unkeyed requests are now limited; pass `onMissingKey: 'deny'` to reject them instead.
  - Existing IPv6 rate-limit counters re-key to `/64` prefixes on upgrade.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.

## 1.3.5

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.3.4

### Patch Changes

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- 0a94f13: Smaller bundles — the internal argument-guard helpers are now tree-shakeable.

  Each package bundles the guard helpers it uses. They were previously built as one object holding all fourteen, which a
  bundler cannot take apart, so every package shipped all of them regardless of how many it called. They are now
  individually importable, and each package pulls in only what it uses.

  No API change: the errors, codes and messages raised by argument validation are identical. Published bundles shrink by
  roughly 7-18% depending on the package.

## 1.3.3

### Patch Changes

- e53ae64: Fix polynomial-ReDoS (quadratic regex backtracking) surfaced by CodeQL, plus small code-quality fixes.
  Bundled `@exortek/shared` utilities (base32, base64, duration) are inlined into the packages listed above, so each
  ships the fix.

  - Replace `/=+$/` trailing-padding strips (base32 / base64 decode, OTP provisioning URI) with linear scans —
    `"=".repeat(n) + "x"` was O(n²).
  - Rework the duration parser regex so surrounding whitespace can no longer cause O(n²) matching (trim first, single
    interior `\s*`).
  - Strip trailing spaces/dots in filename sanitisation with a linear scan — upload filenames are attacker-controlled.
  - Cap email length before the regex in magic-link.
  - Thread the JWT decode label into error messages (removes dead arguments and gives failures which segment broke).
  - Drop a duplicate character in a UA browser-detection regex character class.

  DoS-hardening and hygiene only — no API or behavioural change for valid input.

## 1.3.2

### Patch Changes

- 40fc707: Remove stale Hono/Elysia references left over from their removal in an earlier major — the published
  `description` field and a few internal JSDoc comments still advertised/described the removed adapters.

## 1.3.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.
- 689cf87: Replace `fastify-plugin` npm dependency with `@exortek/shared/fastify-plugin` — a built-in drop-in that
  covers skip-override, display-name, plugin-meta, version constraints, and encapsulate. Users no longer need to
  `npm i fastify-plugin` alongside fastify.

## 1.3.0

### Minor Changes

- 48f1b5e: Remove 28 `ErrorCode` enum members that were defined but never thrown by any code path. These were
  speculative reservations — the actual failure modes use boolean returns or plain objects by design. READMEs updated to
  match.

### Patch Changes

- d28fbfb: Add `formField` option to CSRF middleware, decoupling the form `<input name="…">` from the cookie name.
  Defaults to `cookieName` for backwards compatibility.
- 48f1b5e: Remove dead Fastify CSRF cookie fallback that would have emitted a malformed `Set-Cookie` header if the
  unreachable code path were ever reached.

## 1.2.0

### Minor Changes

- **BREAKING (adapter surfaces).** Hono and Elysia middleware adapters are removed. `@exortek/security/hono` and
  `@exortek/security/elysia` subpath exports no longer exist; the associated `peerDependencies` / `peerDependenciesMeta`
  entries are gone; framework keywords are trimmed. The package now targets **Express + Fastify** exclusively — the
  classic Node stack this repository positions around.

  Migration: pin `@exortek/security@1.1.2` if you depend on either adapter, or lift the handful of ~60-line adapter
  modules from that release's tarball into your own repo — they compose over the same core primitives that ship in
  `middleware/core.js`.

- **`webhookVerifyStripe`** — new helper for verifying Stripe-style webhook signatures (`t=<timestamp>,v1=<hex>`
  envelope) with a configurable replay-tolerance window. Complements the existing generic `webhookVerify`.

- Middleware **adapter kit** — `AdapterContext` interface + framework-neutral runners in `middleware/core.js`. External
  consumers who want to add a fifth framework can now do so without re-implementing the CSRF / rate-limit / headers /
  CORS pipeline.

- Internal: argument guards bind through `@exortek/shared/asserts` via `internal/guards.js`; `webhookVerify` timing-safe
  compare now delegates to `@exortek/shared/timing-safe`.

## 1.1.2

### Patch Changes

- a1cd6b1: `getClientIp` walks `X-Forwarded-For` **right-to-left** when `trustProxy` is an allowlist, returning the
  first untrusted hop instead of the left-most entry. The old behaviour was spoofable: an attacker could send their own
  `X-Forwarded-For: 1.2.3.4` header, a conforming proxy would _append_ the real address, and `trustProxy: ['proxy-ip']`
  still returned the attacker-controlled left-most value — bypassing rate-limit keys, poisoning IP logs, and misleading
  fingerprint binding.

  Also new: `proxyCount: N` skips **N** rightmost hops and returns the `(N + 1)`-th from the right — an
  addresses-not-known alternative to `trustProxy: string[]` for setups like Cloudflare + a k8s ingress. `proxyCount`
  wins over `trustProxy` when both are set.

  `trustProxy: true` keeps its left-most behaviour for backwards compatibility but is now documented as unsafe unless
  the first proxy strips inbound XFF headers — prefer `trustProxy: string[]` or `proxyCount` in production.

## 1.1.1

### Patch Changes

- 07233f2: Fix the Redis rate-limit store's `get()` for token-bucket / leaky-bucket state. The Lua `READ_SCRIPT` coerced
  the raw value with `tonumber` before returning it to JS, which turned every bucket state (compact strings like
  `'4.5|1234567890'`) into `nil` — the algorithms then saw a permanently-null bucket and only the first CAS-from-absent
  write ever succeeded, so a burst against a `capacity: N` token-bucket let exactly **1** request through instead of
  `N`.

  Return the raw stored value from the Lua script and coerce to a number in JS only when the value parses as an integer.
  Numeric callers (`sliding`, `with-ban`, `read`, `incr`) still see integer counts; bucket algorithms now see their
  opaque state string.

  Uncovered by the live-Redis integration test `redis: tokenBucket concurrent burst never overspends capacity`.

## 1.1.0

### Minor Changes

- 8c81799: **Rate-limit atomicity under concurrency.**

  - Stores gain two optional atomic methods: `decr(key)` (exists-guarded, clamped at zero) and
    `compareAndSet(key, expected, value, ttlMs)` (`expected: null` = key must not exist). The bundled memory and Redis
    stores implement both — Redis via Lua scripts registered alongside the existing `incr`/`read` ones. `customStore`
    passes them through when the backing implementation provides them.
  - `sliding` now rolls back a rejected request's tentative increment through atomic `decr` when available, instead of a
    read-modify-write `set` that could clobber concurrent increments and under-count the window.
  - `tokenBucket` / `leakyBucket` now write their state through `compareAndSet` in an optimistic-concurrency retry loop
    — concurrent requests can no longer double-spend a token / slot on the bundled stores. If a (broken) store's CAS
    never succeeds, the request is denied fail-closed rather than written racily. Stores without `compareAndSet` keep
    the previous last-writer-wins behavior.

  **Other fixes rolled into this release:**

  - Hono `securityMiddleware` now stamps static security headers (CSP, HSTS, etc.) **before** running CORS / rate-limit
    / CSRF, so terminal `429` / `403` responses carry them too. Matches the Express and Elysia adapters.
  - `slowDown.window` parsing now delegates to the shared rate-limit `parseDuration`, so it additionally accepts the `w`
    (week) suffix. Existing `ms` / `s` / `m` / `h` / `d` values are unchanged.
  - Build hygiene: `build` / `clean` now also remove `tsconfig.tsbuildinfo` so `tsc --incremental` cannot leave stale
    `.d.ts` artifacts behind.

## 1.0.1

### Patch Changes

- 032b70b: - **`sanitizeBody` blocks prototype poisoning unconditionally.** Keys named `__proto__`, `constructor`, and
  `prototype` are always dropped, and surviving entries are written with `Object.defineProperty` as own properties — the
  prototype chain of the sanitised output is inert even under crafted payloads.
  - **Hono / Elysia rate-limit no longer trusts `X-Forwarded-For` by default.** Without a proxy in front,
    `X-Forwarded-For` is client-controlled — trusting it lets an attacker rotate the header to mint unlimited rate-limit
    buckets. The adapters now fall back to the socket peer address unless the caller opts in with
    `rateLimit: { trustProxy: true }` or supplies a `keyGenerator` that reads their platform's trusted header
    (`CF-Connecting-IP`, `Fastly-Client-IP`, …). Fastify and Express were already safe (`req.ip` respects each
    framework's own `trustProxy` setting).
  - **`slowDown` DoS caveat documented.** The helper holds each throttled request open on `setTimeout`, so under
    sustained abuse the delay itself ties up sockets and event-loop slots. The JSDoc and web docs now spell out the
    mitigations (`http.Server.maxConnections`, `limit_conn`, chaining behind a hard rejecting limiter).

## 1.0.0

### Major Changes

- Initial release. Framework-agnostic defensive HTTP layer for Node.js 22+ — CSRF, rate limiting, helmet-style headers,
  CORS, safe redirects, and 17 focused defensive helpers. Adapters for Fastify, Express, Hono, and Elysia.

  Highlights:

  - **csrf** — signed / unsigned / session-bound tokens; HMAC + timing-safe.
  - **rate-limit** — fixed / sliding / token-bucket / leaky-bucket + `multi` combinator + `withBan` escalation policy.
    Backends: memory (true LRU), Redis (atomic Lua, `defineCommand` EVALSHA on ioredis), custom.
  - **headers** — CSP with build-time source validation, HSTS with preload-eligibility guard, COOP/COEP/CORP, Referrer,
    Permissions, frameguard, noSniff, XSS-Protection.
  - **cors** — 6 origin flavours including sync/async predicates, preflight handling, `credentials: true` guard rails.
  - **redirect** — `safeRedirect` catches every classic open-redirect vector (protocol-relative, javascript:/data:
    schemes, userinfo tricks, control chars). Ships with `extractReturnUrl` and `isSameOrigin` for typical
    login-callback flows.
  - **17 helpers** — `getClientIp`, `bearer`, `checkOrigin`, `webhookVerify`, `sanitizeBody`, `sanitizeParams`,
    `safeJoin`, `sanitizeFilename`, `freezePrototypes`, `timeout`, `bodyLimit`, `honeypot`, `slowDown`, `safeJsonParse`,
    `constantTimeEqual`, `parseCspReport`, `cspNonce`.
  - **Adapters** — Fastify, Express, Hono, Elysia. Each ships a bundle (`securityMiddleware` / `securityPlugin`) AND
    per-concern middleware so you can pick just CORS or just rate-limit.
  - **Configurable rate-limit response headers** — `'legacy'` (default), `'draft'` (RFC 9331), `false`, or a per-field
    override.

  Runtime footprint: `node:crypto` + `node:path`, plus `fastify-plugin` (~3 KB) only when the `/fastify` subpath is
  imported. Every other framework is an optional peer.

  Ships with 238 tests (237 passing + 1 Redis integration gated on `REDIS_URL`). Pure JavaScript source, TypeScript
  types generated from JSDoc.
