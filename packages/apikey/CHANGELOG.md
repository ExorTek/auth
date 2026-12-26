# @exortek/apikey

## 2.1.0

### Minor Changes

- 4512a76: `createApiKey` now accepts `/` in scope strings so path- and URL-style scopes such as `repo/read` and `https://api.example.com/read` pass validation.
- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.

## 2.0.0

First release of the 2.x line. It collects every change since 1.2.0; upgrade notes: https://auth.memet.dev/apikey/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 1.2.0 break existing callers: the middleware no longer returns the failure reason and renames its 403 body, and `revokeApiKey`, `revokeAllForUser`, `listApiKeys` and `rehashApiKey` throw `STORE_ERROR` instead of the driver error. Upgrade notes: https://auth.memet.dev/apikey/upgrading
- a63b116: `updateLastUsed` no longer rewrites the whole key record, and is throttled.

  With `updateLastUsed: true`, every successful verify used to call `store.update(id, { lastUsedAt })`. On Redis that reads the record and writes the whole JSON back, so a write landing in between was lost. A scope an operator had just removed came back, and a rehash to the newest pepper was reverted, so the key stopped verifying once the old pepper was dropped.

  - Stores gain an optional `touch(id, at)`. The Redis store writes `lastUsedAt` to its own `<keyPrefix>lu:<id>` key and merges it into the record on every read, in the `MGET` it already sends. The memory store updates the one field. `verifyApiKey` uses `touch()` when the store has it, and `update()` otherwise.
  - **Behaviour change:** new option `lastUsedThrottleMs` (default `60000`, also accepted by the middleware) skips the write while the stored `lastUsedAt` is younger than that. `lastUsedAt` is now accurate to a minute by default; pass `0` to write on every verify as before.
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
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
- 452df30: **Behaviour change.** The middleware answers every key-dependent 401 with `{ error: 'invalid_api_key' }` and a missing scope with 403 `{ error: 'insufficient_scope' }`; the bearer scheme sends `WWW-Authenticate` (RFC 6750). Before, the body named the reason (`not_found` vs `bad_secret`), an existence oracle for key ids. Set `exposeReason: true` to get the old body back; the new `onFailure(ctx, verifyResult)` hook receives the real reason for logging.
- 3cb5602: Close gaps in the key lifecycle: turning peppers on no longer locks out existing keys, a revocation is reported to one caller only, scopes are validated, list rows no longer carry the storage hash, and a store outage is no longer labelled as a bad key.

  **Breaking changes**

  - **Breaking:** `createApiKey` validates `scopes`: each scope must match `/^[A-Za-z0-9_.*:-]{1,128}$/` and a key holds at most 64 scopes, else `INVALID_ARGUMENT`. Scopes with `/`, spaces or control characters, empty scopes and longer lists used to be stored as-is.
  - **Breaking:** `listApiKeys` rows no longer include the storage `hash`. Pass `includeHash: true` for a migration or export job.
  - **Behaviour change:** on a store outage the Express and Fastify middleware answer `503 { error: 'service_unavailable', reason: 'store_unavailable' }` instead of `{ error: 'invalid_api_key', … }`, still without a `WWW-Authenticate` header.
  - **Behaviour change:** with `peppers` set, a key whose record has no `pepperVersion` (minted before peppers were turned on) is also checked against its unpeppered hash. A match verifies with `needsRehash: true`, and `rehashApiKey` now accepts it and moves it to the newest pepper. Such keys used to fail with `bad_secret`.
  - **Behaviour change:** the Redis store's `revoke` claims the revocation tombstone with `SET NX` first, so of concurrent `revokeApiKey` calls exactly one returns `true`, and `revokeAllForUser` counts each key once. Every concurrent caller used to get `true`. Only the winner patches the record, through the compare-and-set update.

  **Fixes**

  - The memory store's `update` copies the patch, so arrays and objects the caller passed in (`scopes`, `metadata`) are no longer shared with the stored record.
  - A `peppers` array is validated and copied once per array instead of on every call; replacing or adding a pepper in place is still picked up.
- 52c3a1d: Store factories refuse unknown options.

  - **Breaking:** `memoryStore(options)` and `redisStore(client, options)` throw `INVALID_ARGUMENT` for an option name they do not take, and for an `options` argument that is not an object. The error names the unknown key and lists the valid ones (`redisStore`: `keyPrefix`; `memoryStore`: `maxKeys`). Before, an unknown key was ignored: `redisStore(client, { prefix: 'app1:' })` kept the default key prefix, so two applications that each set their own `prefix` shared one key space on the same Redis.
- c7599f3: Stores: supported Redis clients, Redis Cluster, a bounded memory store and a revocation that sticks.

  **Breaking changes**

  - **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
  - **Breaking:** the Redis store refuses, with `INVALID_ARGUMENT` naming the command, a client that lacks the set commands it needs (`sadd`, `srem`, `smembers`, or their camelCase forms). Such a client used to be accepted and kept no per-user index, so listing and "revoke all" silently did nothing.
  - **Behaviour change:** an update of a Redis record that expires between the read and the write no longer brings it back without an expiry (`SET … KEEPTTL XX`); the update then reads as not found.
  - **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
  - **Breaking:** the memory store holds at most `maxKeys` records (default 100000). Expired keys are reclaimed first; then a new key is refused with the new error code `STORE_FULL` (503). It used to grow without bound.
  - **Behaviour change:** once a key is revoked, the memory store ignores `revokedAt` and `revokedReason` in an update patch, as the Redis store already did. A patch could clear the revocation.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - Redis Cluster works with ioredis `Cluster` and node-redis `createCluster` without a change of key names: multi-key reads and deletes run key by key and a scan covers every master. Before, ioredis `Cluster` failed with `CROSSSLOT` on reads, listing and revocation.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- 1831523: Aliases that line the store packages up with each other; nothing is renamed or removed.

  - `@exortek/session/stores` exports `memoryStore`, `redisStore` and `customStore`.
  - `@exortek/apikey/express` and `@exortek/apikey/fastify` are the same modules as `./middleware/express` and
    `./middleware/fastify`.
  - `@exortek/challenge` exports `DEFAULT_PREFIX`.

### Patch Changes

- a63b116: Redis stores: two stores that share a `keyPrefix` no longer share, and empty, each other's per-user index.

  The session, API-key, magic-link and OAuth refresh-token stores keep an index set per owner at `<keyPrefix><indexPrefix><value>`. The session and API-key stores both use `u:`. An application that gave both the same `keyPrefix` got one set holding session ids and API-key ids, and every read of it removed the other store's ids as stale. After that, `revokeAllForUser` of either store revoked nothing, `listByUser` was empty and `countActive` reported 0, without any error.

  The index set is now named per store kind: `<keyPrefix>u:sess:<uid>`, `<keyPrefix>u:apikey:<userId>`, `<keyPrefix>e:mlink:<email>`, and `u:refresh:<familyId>` under the OAuth refresh-token prefix. For this release the set under the old name is still read (never written), so index entries written before the upgrade stay reachable; an entry whose record belongs to another store is skipped instead of removed. Each index read now sends one extra `SMEMBERS` / `SCARD` for the old set, in parallel.

  Redis record updates that do not start from a record the caller just read (API-key `update`, OAuth refresh-token updates) now write through a compare-and-set script and retry when the record changed in between, so two updates that cross both land.
- d21e164: The session Redis store now runs on the same record store as the other packages (same key layout).

  - `session`: a sid that was `put` again under another user no longer shows up in, or gets revoked with, the old user's
    sessions.
  - `apikey`: a revocation tombstone that cannot be parsed now keeps the key revoked instead of being ignored.
- 2d65912: `maskApiKey` is deprecated. It is the same function as `mask`; use `mask`. The alias is removed in the next major.
- 452df30: The in-memory store now deep-copies records on the way in and out, and `verifyApiKey` returns a frozen `scopes` array. Before, a handler that did `req.apiKey.scopes.push('admin:*')` permanently widened the stored key for every later request in single-process and test setups.
- e51dc36: The Redis store now reports the revocation time stored in the tombstone as `revokedAt`. Before, a record overwritten by a concurrent update showed the time of each read instead.
- f04ac7e: Redis store: a failing Redis command now rejects with `STORE_ERROR` (500, driver error on `cause`) instead of the raw driver error.
- 2e630f1: The middleware reads the `Authorization` header with the same Bearer parser as the rest of the toolkit: the scheme and the key must be separated by a space, not a tab.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- eb14065: Declare `ioredis` and `redis` as optional peer dependencies (the Redis stores accept either client) and export `./package.json`, matching `@exortek/session` and `@exortek/paseto`.
- 092df28: The Fastify plugin declares the Fastify range it supports (`^4.28.0 || ^5.0.0`), as its peer dependency already states, so registering it on an unsupported Fastify fails early.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 1.2.0

### Minor Changes

- d370002: - `rehashApiKey` checks the presented secret against the stored hash before replacing it (anyone knowing a key id could overwrite its hash).
  - `verifyApiKey` compares the secret before reporting `revoked` / `expired`, and accepts only the canonical spelling of a key (lowercase / I / O variants no longer verify).

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - When a record is stored again under the same id with a different owner (`userId` / `email`), the previous owner no longer lists it, and per-owner bulk revocation (`revokeAllForUser`, `revokeByEmail`) no longer reaches it.

## 1.1.3

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.1.2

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

## 1.1.1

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

## 1.1.0

### Minor Changes

- b1f5d6e: Add `customStore(impl)` — wrap your own `ApiKeyStore` implementation with validation (fails at construction
  time if a required method is missing) and transparent sync/async wrapping, instead of hand-assembling the interface
  yourself.

### Patch Changes

- 40fc707: Docs: add a "Rate limiting" section explaining why `@exortek/apikey` ships no built-in limiter and how to
  front the mint/verify routes with `@exortek/security`'s rate-limit (with a runnable demo in both example servers);
  document the previously-undocumented `revokeAllForUser` and `listApiKeys` functions; align README structure (badges,
  `Why`, `Highlights`, `Links`) with the rest of the `@exortek/*` packages.

## 1.0.2

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.
- 689cf87: Replace `fastify-plugin` npm dependency with `@exortek/shared/fastify-plugin` — a built-in drop-in that
  covers skip-override, display-name, plugin-meta, version constraints, and encapsulate. Users no longer need to
  `npm i fastify-plugin` alongside fastify.

## 1.0.1

### Patch Changes

- 31223e4: Consolidate duplicated store internals into @exortek/shared utilities (redis-helpers, incr-store,
  record-store). No public API changes.

  apikey: fix Redis store race condition where a concurrent update() could silently un-revoke a key — revocations now
  use a tombstone key that update() never touches.

  apikey: fix memory store put() storing by reference instead of copying — now consistent with getById()'s copy-on-read
  contract.

## 1.0.0

### Initial release

- **`createApiKey(options)`** — mint a Stripe-style 3-segment token `<prefix>_<id>_<secret>` (base32-crockford, no
  ambiguous glyphs). Stores an HMAC-SHA256 hash of the secret plus a plaintext id for O(1) lookup. Optional peppers
  (newest-first array, each ≥16 bytes) turn a stolen DB into a non-crackable artifact.
- **`verifyApiKey(rawKey, options)`** — parse, look up by id, timing-safe hash compare, expiry / revocation / scope
  enforcement. Returns `{ valid: true, userId, scopes, id, prefix, name?, environment?, metadata?, needsRehash? }` or
  `{ valid: false, reason }` — never throws on a bad key.
- **Scopes:** `hasAll` / `hasAny` / `covers` with `*` super wildcard and `namespace:*` suffix wildcard.
- **Pepper rotation:** verify against every pepper, mint with the newest; `needsRehash: true` in the verify result
  signals the secret matched an older pepper so `rehashApiKey` can silently migrate storage.
- **`revokeApiKey`** (by key or id), **`revokeAllForUser`**, **`listApiKeys`** (sorted most-recently-used first).
- **`mask(key)`** log-safe display, **`parseApiKey(key)`** unverified segment extraction.
- **Stores:** `memoryStore()` and `redisStore(client, options?)` under the `@exortek/apikey/stores` subpath. Standard
  CRUD (`put` / `getById` / `update` / `revoke` / `revokeAllForUser` / `listByUser`) — bring your own by implementing
  the interface.
- **Middleware:** Express (`@exortek/apikey/middleware/express`) and Fastify (`@exortek/apikey/middleware/fastify`)
  adapters over a shared `middleware/core.js` — `Authorization: Bearer <key>` by default, configurable header + raw
  scheme + opt-in query-param fallback. Attaches the verify result to `req.apiKey`.
- **Errors:** `ApiKeyError` + `ErrorCode` catalogue (`INVALID_ARGUMENT` / `INVALID_PREFIX` / `INVALID_PEPPER` /
  `STORE_ERROR`). Expected verify failures surface as `{ valid: false, reason }`, not exceptions.
