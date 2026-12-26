# @exortek/challenge

## 3.1.0

### Minor Changes

- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.

### Patch Changes

- 27ff432: Reduce per-request and sweep hot-path overhead: read mTLS peer certificates lazily via `getPeerX509Certificate()`, build the `metadataDocument()` once and hand each caller a copy, and sweep in-memory bounded maps incrementally.

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/challenge/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 2.0.0 break existing callers: empty-string `userId`, `method`, `step` or `nextStep` now throw, a full memory store reports `store_full` instead of `store_unavailable`, and a bad `prefix` throws `INVALID_PREFIX` instead of `INVALID_ARGUMENT`. Upgrade notes: https://auth.memet.dev/challenge/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 97d9bd4: **Behaviour change.** `createChallenge` refuses an empty-string `userId`, `method`, `step` or `nextStep` with `INVALID_ARGUMENT`, and `verifyChallenge` refuses an empty `expectedUserId`, `expectedMethod`, `expectedStep` or `expectedNextStep`. Before, `createChallenge({ userId: '' })` silently dropped the field, so a later `expectedUserId: ''` could never match. `@exortek/passkey` rejects an empty `user.id` / `userId` / `expectedUserId` with its own `PasskeyError`.

  The docs now say plainly that the challenge token is signed, not encrypted: its payload (`userId`, `ip`, `ua`, `metadata`) is readable by whoever holds it, so keep it server-side or in an encrypted cookie.
- 1f6fbbb: Security: report a full memory store as `store_full`, and correct the docs.

  `verifyChallenge` now returns `reason: 'store_full'` when the memory store has no room for a new single-use marker, instead of `store_unavailable`, so a capacity problem can be told apart from an outage. The memory store never evicts a live marker (that would reopen the token's replay window); the README and docstring wrongly described LRU eviction. They now explain how to size `maxKeys` (peak ceremonies per second times the token TTL), and recommend rate-limiting the endpoints that mint and consume tokens and using Redis in production. **Behaviour change:** code that matched `store_unavailable` for a full store should also handle `store_full`.
- 52c3a1d: Store factories refuse unknown options.

  - **Breaking:** `memoryStore(options)` and `redisStore(client, options)` throw `INVALID_ARGUMENT` for an option name they do not take, and for an `options` argument that is not an object. The error names the unknown key and lists the valid ones (`redisStore`: `keyPrefix`; `memoryStore`: `maxKeys`, `sweepMs`). Before, an unknown key was ignored: `redisStore(client, { prefix: 'app1:' })` kept the default key prefix, so two applications that each set their own `prefix` shared one key space on the same Redis.
- c7599f3: Replay store: validated counters, custom stores and durations.

  **Breaking changes**

  - **Breaking:** the counter store behind replay and attempt limits refuses a TTL that is not a positive finite number of milliseconds (`NaN`, `undefined`, a string, `0`), and a Redis reply that is not `[count >= 1, ttl]`, with `STORE_ERROR`. The memory store used to keep such an entry forever.
  - **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - The Redis store docs tell ioredis users to set `autoResendUnfulfilledCommands: false`: a counter cannot tell a resent command from a second use.
  - The `IncrStore` type is defined once; `./stores` re-exports it.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 3cb5602: New `chall_v2` token format signed with a sub-key of the secret, `consume` that spends every token, a strict store reply check, `expectedUa`, and IP binding that compares addresses in canonical form.

  - **Breaking:** new tokens use the `chall_v2` format, signed with `HMAC-SHA256(secret, 'exortek/challenge/v2/sig')` instead of the raw secret, so a secret shared with another token family (such as magic links) cannot make that family's tokens verify as challenges. A custom `prefix` signs with the same sub-key. `DEFAULT_PREFIX` is `'chall_v2'`, and `prefix: 'chall_v1'` is treated as the default. Tokens minted by this version do not verify on earlier versions: finish a rolling deploy before relying on them. `chall_v1` tokens, and custom-prefix tokens issued before this version, still verify with the raw secret until they expire; that path is removed in the next major.
  - **Behaviour change:** `verifyChallenge({ consume: true, store })` now spends every token, including one minted without `singleUse: true`: it calls `store.incr(jti, ttl)` and a second verify with `consume: true` fails with `replay`. It used to skip the store for such tokens, so a verifier that asked for single use got none when the issuer had not set the flag. A `singleUse` token verified without `consume` still fails with `consume_required`.
  - **Breaking:** a store reply that is not `{ count: <positive integer> }` fails the verify with `store_unavailable`. It used to be `replay`, and `{ count: 0 }` or a negative count was accepted.
  - `verifyChallenge({ expectedUa })` compares the token's `ua` claim and fails with the new reason `ua_mismatch` when it differs or is absent. Add it to any exhaustive `switch` on `reason`.
  - With `ipBinding`, both addresses are compared in canonical form: `::1` equals `0:0:0:0:0:0:0:1`, hex case and a zone id do not matter, and `::ffff:192.0.2.7` equals `192.0.2.7`. Two spellings of one address used to fail with `ip_mismatch`.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- b97957c: `secret` now accepts a list, newest first, so the signing secret can be rotated without invalidating outstanding tokens. `createChallenge` signs with the first entry and `verifyChallenge` accepts a token signed with any entry. A single secret behaves as before.

  A badly shaped `prefix` option now throws with `code: 'INVALID_PREFIX'` instead of `INVALID_ARGUMENT`, matching `@exortek/apikey` and `@exortek/magic-link`. If you branch on the code for this case, update it. A token carrying a different prefix still returns `reason: 'malformed'`.
- 1831523: Aliases that line the store packages up with each other; nothing is renamed or removed.

  - `@exortek/session/stores` exports `memoryStore`, `redisStore` and `customStore`.
  - `@exortek/apikey/express` and `@exortek/apikey/fastify` are the same modules as `./middleware/express` and
    `./middleware/fastify`.
  - `@exortek/challenge` exports `DEFAULT_PREFIX`.
- f04ac7e: New `ErrorCode.STORE_ERROR` (500). Redis store: EVAL failures are now `STORE_ERROR` (500, driver error on `cause`) instead of `INVALID_ARGUMENT`. `verifyChallenge` still returns `store_unavailable`.

### Patch Changes

- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 3bd8662: Rebuilt with an updated internal counter store. No behaviour change: single-use markers are still never evicted.
- eb14065: Declare `ioredis` and `redis` as optional peer dependencies (the Redis stores accept either client) and export `./package.json`, matching `@exortek/session` and `@exortek/paseto`.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 2.0.0

### Major Changes

- d370002: - Verifying a `singleUse` challenge without `consume: true` fails with the new reason `consume_required` instead of passing (it used to verify any number of times).
  - The memory store never evicts a live key when full — a new key throws (verify reports `store_unavailable`) instead of reopening another token's replay window.
  
  **Migration:** pass `consume: true` and the store when verifying single-use challenges; size the memory store's `maxKeys` for peak load.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.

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

- 828f4ae: Fix Redis TTL and Lua handling so both supported clients behave the same.

  The internal helper that writes a key with an expiry tried the `ioredis` argument form and fell back only if it threw.
  node-redis does not throw on that form — it accepts the call and stores the key with **no expiry at all**, so the
  fallback never ran and the TTL was silently dropped. Anything given a lifetime through this path never expired on
  node-redis: OAuth 2 authorization codes, PAR request URIs and device codes among them.

  The shared counter behind `challenge` and `magic-link` rate limiting had the same problem in its Lua call, where it
  surfaced as a failure rather than silence, and let the driver's own error escape instead of the package's.

  Both now dispatch on the detected client, and counter failures are reported as the calling package's error type with a
  `code` you can branch on.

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

- 76f8f83: Add `customStore(impl)` — wrap your own `IncrStore` implementation with validation (fails at construction
  time if `incr` is missing) and transparent sync/async wrapping.

### Patch Changes

- 40fc707: Docs: document the previously-missing `prefix` option on `verifyChallenge` (it was already documented on
  `createChallenge`); align README structure (badges, `Why`, `Highlights`, `Links`) with the rest of the `@exortek/*`
  packages.

## 1.0.2

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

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

- **`createChallenge(options)`** — issue an HMAC-signed challenge token carrying `userId` / `method` / `step` /
  `nextStep` / `metadata` across a multi-step auth flow. Optional `ipBinding` stamps the origin IP into the payload;
  optional `singleUse` marks the token for one-shot consumption via a caller-supplied store.
- **`verifyChallenge(token, options)`** — HMAC-verify, expiry-check, and optionally match `expectedUserId` /
  `expectedMethod` / `expectedStep` / `expectedNextStep`, plus IP match when the token was IP-bound. Returns
  `{ valid: true, payload }` on success or `{ valid: false, reason }` on any expected failure; never throws on bad
  tokens, only on programmer errors.
- **Stores** — ships `memoryStore()` (single-node / dev, LRU + TTL sweep) and `redisStore(client)` (cluster-safe, single
  Lua round-trip per verify) under the `@exortek/challenge/stores` subpath. Any object exposing
  `incr(key, ttlMs) → { count }` also works — e.g. `@exortek/security`'s rate-limit stores.
- **Token format:** `<prefix>.<base64url(payload)>.<base64url(hmac)>` — deliberately not a JWT so the two token families
  cannot be confused at a call site. Prefix defaults to `chall_v1`; callers can override via `options.prefix` (e.g.
  `'server_challenge'`, `'myapp_v1'`) to brand the wire format for their service. Must match `/^[A-Za-z0-9_-]{1,32}$/`,
  and the same prefix must be used at create and verify time.
- **Errors:** stable `ErrorCode.INVALID_ARGUMENT` / `ErrorCode.INVALID_SECRET` codes on the `ChallengeError` class.
