# @exortek/session

## 3.1.0

### Minor Changes

- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/session/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 2.0.0 break existing deployments.

  **Every cookie issued by 2.0.0 is refused after the upgrade.** Session cookies now carry `typ: 'sess'` and trusted-device cookies `typ: 'td'`, and each reader requires its own value. Cookies from 2.0.0 carry no `typ`: every user signs in again once, and every trusted device is forgotten, so users pass the second factor once more. There is no compatibility reader; plan the upgrade for a time when one forced sign-in is acceptable.

  Also: plain logins get a browser-session cookie (only `rememberMe` sets `Max-Age`); store failures throw `SessionError` `STORE_ERROR`; `rotate()` fails with `SESSION_NOT_FOUND` when the user's sessions were revoked while it ran.

  This version depends on `@exortek/crypto` 3.x. An application that also imports `@exortek/crypto` 2.x directly ends up with two copies, and `err instanceof CryptoError` does not match across them: upgrade crypto in the same step. Upgrade notes: https://auth.memet.dev/session/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- a63b116: **Breaking for code that rotates while revoking: `rotate()` now fails with `SESSION_NOT_FOUND` when the user's sessions were revoked while it ran.**

  `rotate()` spends the old session and then stores its successor. `revokeAllForUser()` revokes the sessions the user's index lists when it reads it. A call that landed between those two steps missed the successor, which stayed valid until its absolute expiry. With two workers on Redis this happened in about a third of the rounds. A stolen session that was being rotated survived the victim's "log out everywhere"; `revokeAllExceptCurrent()` had the same gap.

  - Session records carry `authAt`, the time of the login behind them; `rotate()` keeps it.
  - `revokeAllForUser()` and `revokeAllExceptCurrent()` first record a per-user cut-off (with the kept session for the latter) through the new optional store methods `setUserCutoff` / `getUserCutoff`, then revoke as before. The bundled memory and Redis stores implement them; on Redis the cut-off is `<prefix>rb:<uid>` and lives five minutes.
  - After storing a successor, `rotate()` reads the cut-off. When the login predates it and the session is not the kept one, the successor is revoked and `rotate()` throws `SESSION_NOT_FOUND`. A login after the revocation is not affected. Custom stores without the two methods behave as before.
- 22969f5: A failing store is now reported the same way by every function, custom stores included.

  **Behaviour change.** Functions that used to let the store's own error escape now throw the package error with
  `code: 'STORE_ERROR'` and the original on `err.cause`. If you catch driver errors around these calls, read `err.cause`.

  - `apikey`: `revokeApiKey`, `revokeAllForUser`, `listApiKeys`, `rehashApiKey`.
  - `magic-link`: `createMagicLink` (rate counter and pending-link trim), `listPendingForEmail`, `revokeAllForEmail`.
  - `session`: every manager call that reaches the store. `sessions.store` still returns your object.
  - `opaque`: `create` and `revoke` throw `STORE_ERROR`, or the new `STORE_FULL` (503) when the store is at capacity.
    `verify` no longer rejects: it resolves `{ valid: false, reason: 'store_unavailable' }`. The introspection handler
    passes the `OpaqueError` to `onError`.

  `@exortek/opaque` `create` also rejects an `expiresIn` that does not parse or is not positive with `INVALID_ARGUMENT`;
  `0` or a negative value used to mint an already expired token.
- 6358439: Security: atomic rotation on shared stores, token purpose binding, browser-session cookies, and a safer memory store.

  - **Rotation is single-use across processes.** Stores may implement an optional `consume(sid, reason)` that resolves `true` for exactly one caller. `rotate()` uses it when present, so two workers rotating one cookie no longer both mint a successor. The Redis store implements it with `SET NX`; a custom store can pass it through. The loser gets `SESSION_NOT_FOUND`.
  - **Sealed tokens carry a purpose.** Session tokens are written with `typ: 'sess'` and trusted-device cookies with `typ: 'td'`, and each reader requires its own value, so a trusted-device cookie that carries a `sid` no longer decodes as a session token. **Behaviour change:** session cookies issued by an earlier version have no `typ` and are refused once, so those users sign in again.
  - **Only `rememberMe` sessions get a persistent cookie.** `Max-Age` is now emitted only when `rememberMe` is true; other sessions (and impersonation sessions) end with the browser session. Server-side expiry is unchanged, and `rotate()` keeps the cookie kind. **Behaviour change:** apps that relied on every session cookie persisting will see plain logins end when the browser closes.
  - **Memory store:** new `maxSessionsPerUser` (default 50) so one account cannot fill the store and evict other users; records are copied in and out so mutating `session.claims` no longer changes a stored session without `update()`.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.
- 47a6e56: **Behaviour change:** `createSessionManager` serialises its cookie options once at construction, so a configuration the browser would refuse — the default `__Host-sid` name with a `domain`, `secure: false` or a `path` other than `/` — throws `INVALID_ARGUMENT` at start-up. It used to build without error and throw at the first `issue()`, in production rather than at boot.
- 092df28: Impersonation, claims and Redis store hardening.

  - **Breaking:** an impersonation session ends when its admin is revoked: `verify()` denies it with `'impersonator-revoked'` when it started before the admin's revocation cut-off, and that cut-off is kept for at least `impersonationTtl`. `markFresh()` inside an impersonation session throws `FORBIDDEN`.
  - **Breaking:** claims must be JSON data (plain objects, arrays, strings, finite numbers, booleans, `null`) of at most `maxClaimsBytes` (default 16 KiB) once serialised; `issue()`, `impersonate()` and `rotate()` throw `INVALID_ARGUMENT` for anything else, where a `Map`, class instance or function was stored and read back changed. A `Date` is stored as its ISO string on both stores.
  - **Breaking:** `req.sessions` is the manager seen through the request, no longer the manager object itself (the manager is its prototype; the adapters still return it). `issue()`, and `rotate()`, `upgrade()`, `impersonate()` and `revoke()` called for the request, update `req.session` to the session the response sets (`null` after a revoke), as does `clearSessionCookie()`.
  - **Breaking:** on the Redis store, `verify()`'s rolling touch writes `lastSeenAt` under its own `seen:` key instead of rewriting the record, so a concurrent change (a demotion, a `markFresh()` stamp) is no longer undone; other updates go through a compare-and-set. An older version running against the same Redis does not read the `seen:` key: upgrade every process together.
  - Revoked records no longer count toward `concurrentLimit` in the memory store.
  - `issue()` at `concurrentLimit` reads the user's sessions once and evicts every one past the limit from that list; the memory store clones only object values on read.
  - `redisStore(client, { dialect: 'ioredis' | 'node-redis' })` for a client wrapper the store cannot recognise.
  - The Fastify plugin declares the Fastify range it supports (`^4.28.0 || ^5.0.0`).
- 47a6e56: **Behaviour change:** `revokeAllForUser` and `revokeAllExceptCurrent` now fire `onRevoke(sid, reason)` once for each revoked session, with that session's id. They used to fire once in total with a made-up first argument (`user:<uid>` or `user:<uid>:except:<sid>`), so an audit log keyed by session id recorded a value that was not one and never saw the individual sessions. An `onRevoke` handler that parsed the `user:` form must now expect real session ids. When `onRevoke` is set, both calls read the user's sessions once before revoking them; the sessions reported are the ones live when the call started.
- 47a6e56: **Breaking:** `createSessionManager` refuses `bindTo` with `bindStrictness: 'soft'` unless `suspiciousActivity` has a handler (`suspiciousActivity: { onDetected }`, or `suspiciousActivity: true` with `events.onSuspicious`), with `INVALID_ARGUMENT`. Soft mode reports a fingerprint mismatch only through `suspiciousActivity`; without it a cookie replayed from another address was accepted and nothing was reported, while `events.onSuspicious` alone was never called.
- c7599f3: Redis store: supported clients, Redis Cluster and a closed update race.

  **Breaking changes**

  - **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
  - **Breaking:** the Redis store refuses, with `INVALID_ARGUMENT` naming the command, a client that lacks the set commands it needs (`sadd`, `srem`, `smembers`, or their camelCase forms). Such a client used to be accepted and kept no per-user index, so listing and "revoke all" silently did nothing.
  - **Behaviour change:** an update of a Redis record that expires between the read and the write no longer brings it back without an expiry (`SET … KEEPTTL XX`); the update then reads as not found.
  - **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.

### Minor Changes

- 6f73c2f: `createSessionManager` accepts `deviceLabel: (userAgent) => string` to replace the built-in device labeller, for example
  with `@exortek/ua`. A throw or a non-string result leaves the session unlabelled.
- 7233671: Trusted-device cookies carry a device id (`issue(userId, { deviceId })`, random when omitted), readable with
  `readDeviceId(req, userId)`. The new `isDeviceRevoked(userId, deviceId)` hook forgets a single device. When it is set,
  cookies issued before this release carry no device id and are refused.
- 1831523: Aliases that line the store packages up with each other; nothing is renamed or removed.

  - `@exortek/session/stores` exports `memoryStore`, `redisStore` and `customStore`.
  - `@exortek/apikey/express` and `@exortek/apikey/fastify` are the same modules as `./middleware/express` and
    `./middleware/fastify`.
  - `@exortek/challenge` exports `DEFAULT_PREFIX`.
- 3bd8662: Security: revoked trusted devices and a missing `await` can no longer slip through.

  - `trustedDevice.verify()` now throws `INVALID_ARGUMENT` when `revokedBefore` returns a Promise, and returns `false` when it returns anything other than a finite number, `null` or `undefined`. Previously an async `revokedBefore` (database, Redis) was silently ignored, so revoked devices kept skipping the second factor. The new `trustedDevice.verifyAsync()` awaits `revokedBefore`, and fails closed if it rejects.
  - `res.clearSessionCookie()` (Express) and `reply.clearSessionCookie()` (Fastify) write the delete-cookie header before revoking. Calling it without `await` before sending the response used to throw `ERR_HTTP_HEADERS_SENT` inside a floating promise and exit the process. Callers who await still see a store failure. The session manager gains `deleteCookie()`.
- 1b4c418: New `ErrorCode.STORE_ERROR` (500). Redis store: a failing Redis command is now `SessionError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error.

### Patch Changes

- a63b116: Redis stores: two stores that share a `keyPrefix` no longer share, and empty, each other's per-user index.

  The session, API-key, magic-link and OAuth refresh-token stores keep an index set per owner at `<keyPrefix><indexPrefix><value>`. The session and API-key stores both use `u:`. An application that gave both the same `keyPrefix` got one set holding session ids and API-key ids, and every read of it removed the other store's ids as stale. After that, `revokeAllForUser` of either store revoked nothing, `listByUser` was empty and `countActive` reported 0, without any error.

  The index set is now named per store kind: `<keyPrefix>u:sess:<uid>`, `<keyPrefix>u:apikey:<userId>`, `<keyPrefix>e:mlink:<email>`, and `u:refresh:<familyId>` under the OAuth refresh-token prefix. For this release the set under the old name is still read (never written), so index entries written before the upgrade stay reachable; an entry whose record belongs to another store is skipped instead of removed. Each index read now sends one extra `SMEMBERS` / `SCARD` for the old set, in parallel.

  Redis record updates that do not start from a record the caller just read (API-key `update`, OAuth refresh-token updates) now write through a compare-and-set script and retry when the record changed in between, so two updates that cross both land.
- d5ca847: Type declarations are more precise. `customStore()` now returns `SessionStore`, so its result can be passed to `createSessionManager({ store })` from TypeScript without a cast. `rotate()` declares its `claims` / `now` options and returns `previousId` as a `string`. No runtime change.
- d21e164: With `concurrentLimit`, the Redis store checks a user's session count with one `SCARD` while they are under the limit,
  instead of reading every session record. `SessionStore.countActive` receives an optional `{ limit }` hint, which custom
  stores may ignore.
- d21e164: The session Redis store now runs on the same record store as the other packages (same key layout).

  - `session`: a sid that was `put` again under another user no longer shows up in, or gets revoked with, the old user's
    sessions.
  - `apikey`: a revocation tombstone that cannot be parsed now keeps the key revoked instead of being ignored.
- a7cf5cf: Use the `ttlSeconds` option of `@exortek/crypto`'s `seal()`. No behaviour change.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- ca3e7e9: Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
- 1938f66: The Fastify plugin no longer duplicates `Set-Cookie` headers. When the reply already carried a cookie, `setSessionCookie` and `clearSessionCookie` sent the earlier cookies a second time.
- fc8c84c: Document the `impersonationReason` field on the `SessionRecord` type.
- edc196e: Memory store: a full store no longer logs out other users to make room for one busy account. With no anonymous session left to evict, it now drops the least-recently-used session of the user holding the most sessions (ties: whoever reached that count first), and falls back to the global LRU only when no user holds more than one. The `maxSessionsPerUser` cap also drops the user's least-recently-used session rather than the first one issued.

  This does not replace rate limiting: an attacker spreading sessions over many accounts can still fill the store, so throttle the login endpoint.
- 02df338: Session and trusted-device cookies accept `cookie.partitioned: true` and emit the `Partitioned` attribute (CHIPS), including on the clearing cookie. It was silently ignored before. `partitioned` with `secure: false` throws `INVALID_ARGUMENT`.
- 2d65912: The Redis store's `countActive` now works when destructured from the store object. Before, it threw a `TypeError`.
- 0a2f6e7: Duration options with an unknown unit (for example `'5 parsecs'`) are now rejected by config validation instead of by the later parse step. The error class and code (`INVALID_ARGUMENT`) are unchanged; the message differs. The validation regex is also no longer quadratic on long whitespace input.
- 47a6e56: `customStore` now passes the optional `setUserCutoff` and `getUserCutoff` methods through. It used to drop them, so a manager on a custom store had no per-user cut-off: a session a `rotate()` in flight stored after `revokeAllForUser` listed the user's sessions survived the revocation, and an impersonation session outlived the revoked admin who started it.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.
- Updated dependencies
  - @exortek/crypto@3.0.0

## 2.0.0

### Major Changes

- ef623b3: - Session and trusted-device secrets must be at least 32 bytes each, checked at configuration time.
  - `impersonation: true` requires `impersonationAuthorize({ admin, targetUserId, reason, req })`; a refusal is the new `FORBIDDEN` (403). A per-call `ttl` can shorten but never exceed `impersonationTtl`.
  - `createTrustedDeviceCookie` accepts `revokedBefore(userId)` for server-side revocation of trusted-device cookies.
  - The memory store evicts in O(1) at capacity (72 → 2.6 µs per insert on a full 10k store); the Redis store skips the re-read on the rolling touch and writes record + index in parallel. Store `update()` takes an optional third `current` argument.
  
  **Migration:** use ≥ 32-byte secrets, and add an `impersonationAuthorize` hook if you enable impersonation.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- Updated dependencies [ef623b3]
  - @exortek/crypto@2.0.0

## 1.4.3

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

- Updated dependencies [89aea87]
  - @exortek/crypto@1.1.1

## 1.4.2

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

- Updated dependencies [b827c5c]
- Updated dependencies [b9e0647]
- Updated dependencies [0a94f13]
  - @exortek/crypto@1.1.0

## 1.4.1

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

- Updated dependencies [e53ae64]
  - @exortek/crypto@1.0.9

## 1.4.0

### Minor Changes

- 46fd779: Add `sessionStore.custom(impl)` (also exported as `customStore`) — wrap your own `SessionStore`
  implementation with validation (fails at construction time if a required method is missing) and transparent sync/async
  wrapping, instead of hand-assembling the interface yourself.

### Patch Changes

- 40fc707: Remove a stale Hono/Elysia mention left over from their removal in an earlier major (the published
  `description` field still advertised the removed adapters); fix a Turkish word that leaked into an English code
  comment in the README.

## 1.3.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.
- 689cf87: Replace `fastify-plugin` npm dependency with `@exortek/shared/fastify-plugin` — a built-in drop-in that
  covers skip-override, display-name, plugin-meta, version constraints, and encapsulate. Users no longer need to
  `npm i fastify-plugin` alongside fastify.
- Updated dependencies [689cf87]
  - @exortek/crypto@1.0.8

## 1.3.0

### Minor Changes

- 48f1b5e: `verify()` now rejects tokens missing `fp` when `bindTo` is configured (fail-closed). Previously, tokens
  without a fingerprint silently bypassed binding checks. `impersonate()` now sets `fp` from the admin request, matching
  `issue()` and `rotate()`.

  Note: existing impersonation sessions issued before this fix will be rejected on next verify when `bindTo` is
  configured — affected users will need to re-authenticate.

- 48f1b5e: Remove 10 dead `ErrorCode` members that were never thrown (MISSING_TOKEN, IDLE_TIMEOUT, REVOKED,
  TOKEN_ROTATION_REQUIRED, FINGERPRINT_MISMATCH, SUSPICIOUS_ACTIVITY, CONCURRENT_LIMIT_EXCEEDED, FRESH_AUTH_REQUIRED,
  IMPERSONATION_INVALID, MISSING_PEER_DEP).

## 1.2.1

### Patch Changes

- 31223e4: Consolidate duplicated store internals into @exortek/shared utilities (redis-helpers, incr-store,
  record-store). No public API changes.

  apikey: fix Redis store race condition where a concurrent update() could silently un-revoke a key — revocations now
  use a tombstone key that update() never touches.

  apikey: fix memory store put() storing by reference instead of copying — now consistent with getById()'s copy-on-read
  contract.

## 1.2.0

### Minor Changes

- **Hono + Elysia adapters removed.** The `@exortek/session/hono` and `@exortek/session/elysia` subpaths (added in
  `1.0.0`) no longer exist. Positioning is the classic Node stack — Express and Fastify only. Elysia is Bun-native in
  practice and Hono's edge-runtime pitch is a domain this stack doesn't target. Removed from `exports`,
  `peerDependencies`, and `peerDependenciesMeta`. `@exortek/session/express` and `@exortek/session/fastify` are
  unchanged. Consumers on those frameworks need to pin `< 1.2.0` (unmaintained) or write their own adapter — session's
  public API stays framework-agnostic.

## 1.1.0

### Minor Changes

- f659550: `deriveCsrfToken` now requires a secret of at least **32 bytes**, matching the floor `@exortek/security`'s
  CSRF module has always enforced. Shorter secrets throw `INVALID_ARGUMENT`. A 32-byte HMAC-SHA-256 secret is the
  smallest value that resists offline brute-forcing of the derived token.

  Callers passing shorter secrets (previously accepted without complaint) must lengthen them — a
  `crypto.randomBytes(32).toString('base64url')` value or any 32-plus-character string is sufficient.

## 1.0.3

### Patch Changes

- 09b6ff7: **Fail-closed when `bindTo` is set but `issue()` is called without `req`.** Previously the manager would
  happily mint a session with no fingerprint, and `verify()` — seeing `payload.fp` undefined — would silently skip the
  binding check. Any application that relied on `bindTo` for defence-in-depth could lose it if a code path called
  `issue()` without threading the request through (admin scripts, background jobs, refactored middlewares). The manager
  now throws `SessionError { code: INVALID_ARGUMENT }` with a message naming the missing `options.req` and explaining
  why.

## 1.0.2

### Patch Changes

- **Fix broken install: `1.0.1` shipped with `"@exortek/crypto": "workspace:^"` in its `dependencies`, which
  `npm install` cannot resolve (`EUNSUPPORTEDPROTOCOL`).** The root release script now goes through `yarn npm publish`,
  which rewrites Yarn's workspace protocol to a real semver range at pack time. This release lists `@exortek/crypto` as
  `^1.0.6` and installs cleanly. No code changed — please upgrade `1.0.1 → 1.0.2` to unblock installs.

## 1.0.1

### Patch Changes

- de29e24: - Fastify adapter JSDoc referred to `reply.setSession` / `reply.clearSession`; the actual decorated methods
  are `reply.setSessionCookie` / `reply.clearSessionCookie`. JSDoc realigned so IDE hints match the runtime API.
  - Build hygiene: `build` / `clean` now also remove `tsconfig.tsbuildinfo` so `tsc --incremental` cannot leave stale
    `.d.ts` artifacts behind.
- Updated dependencies [eaf7921]
  - @exortek/crypto@1.0.6

## 1.0.0

### Major Changes

- 77007e2: Initial release of `@exortek/session`.

  Sealed-cookie session manager built on `@exortek/crypto.seal`. Ships every session concern a backend actually needs,
  opt-in via config flags so callers pay only for what they use.

  **Core (default on):**

  - Sealed cookie via `crypto.seal` — stateless verify hot-path
  - Cookie + `Authorization: Bearer` header extraction
  - Absolute + rolling idle TTL
  - Multi-secret rotation
  - In-process memory store with LRU eviction and background sweep
  - Per-request cache — 3 `verify(req)` calls → 1 decrypt
  - `issue` / `verify` / `rotate` / `touch` / `revoke` / `revokeById` / `revokeAllForUser` / `revokeAllExceptCurrent` /
    `listActive`
  - `deriveCsrfToken` / `verifyCsrfToken` — session-bound synchroniser tokens
  - `SessionError` + 14 stable error codes

  **Opt-in features:**

  - **Anonymous / guest sessions** with `anonymous: true`
  - **Concurrent session limit** — 3 devices max, oldest kicked
  - **Fingerprint binding** — `bindTo: ['ip', 'ua']`; mismatch → hard revoke
  - **Impersonation** — admin-as-user with `impersonatedBy` audit trail
  - **Device labels** — `iPhone 14 · Chrome` from the UA
  - **Session events** — `onIssue`, `onVerify`, `onRotate`, `onRevoke`, `onDeny`, `onSuspicious` callbacks
  - **Suspicious activity detection** — IP change flagging
  - **Sudo mode / step-up authentication** — `requireFreshAuth` + `markFresh`
  - **Remember-me** — doubles the absolute TTL on issue

  **Subpaths:**

  - `@exortek/session/stores/redis` — Redis session store with optional `publishRevocations: true` pub/sub for
    cross-worker cache invalidation. Works with `ioredis` or `node-redis@4+`.
  - `@exortek/session/trusted-device` — separate long-lived HMAC-authenticated cookie for "remember this device" 2FA
    skip. Multi-secret rotation.
  - `@exortek/session/fastify` — plugin with `req.session` + `req.sessions` + `reply.setSessionCookie` /
    `reply.clearSessionCookie`
  - `@exortek/session/express` — middleware with the same shape
  - `@exortek/session/hono` — middleware setting `c.get('session')`, `c.get('sessions')`
  - `@exortek/session/elysia` — plugin using `derive` to inject `session` + `sessions` onto the context

  **Compliance impact** — the following OWASP ASVS V3 rows on `docs/compliance.md` move from 🟡 to ✅:

  - V3.2 Session token via CSPRNG
  - V3.4 Secure / HttpOnly / SameSite cookie flags
  - V3.5 `__Host-` prefix binding
  - V3.7 Server-side invalidation on logout

  **144 unit tests** — errors, cookie, header, token round-trip, memory + Redis stores, manager
  (issue/verify/revoke/rotate/touch), sudo mode, fingerprint, device labels, impersonation, events, suspicious activity,
  CSRF derivation, trusted-device, and the four framework adapters via mocks.

### Patch Changes

- Updated dependencies [31a1159]
  - @exortek/crypto@1.0.5
