# @exortek/opaque

## 3.1.0

### Minor Changes

- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.

### Patch Changes

- 27ff432: Reduce per-request and sweep hot-path overhead: read mTLS peer certificates lazily via `getPeerX509Certificate()`, build the `metadataDocument()` once and hand each caller a copy, and sweep in-memory bounded maps incrementally.

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/opaque/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 2.0.0 break existing callers: `verify` resolves `{ valid: false, reason: 'store_unavailable' }` instead of rejecting, `create` and `revoke` throw `STORE_ERROR`, a full `memoryStore` throws `STORE_FULL` instead of evicting a live token, and `create` refuses a non-positive `expiresIn`.

  This version depends on `@exortek/crypto` 3.x. An application that also imports `@exortek/crypto` 2.x directly ends up with two copies, and `err instanceof CryptoError` does not match across them: upgrade crypto in the same step. Upgrade notes: https://auth.memet.dev/opaque/upgrading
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
- 3d0a6d0: `generate()` no longer treats names from `Object.prototype` as formats: `format: 'toString'` used to return the constant `"[object Object]"` and `generator: 'toString'` returned `usr_[object Undefined]`; both now throw `INVALID_ARGUMENT`.

  `create` stores the absolute expiry in the record (reserved key `_exp`) and `verify` enforces it and strips it from the returned `metadata`, so a custom store that ignores `expiresIn` can no longer keep an expired token alive. An expired token still reports `{ valid: false, reason: 'not_found' }`. Records written before this change carry no `_exp` and keep working; metadata passed to `create` may not use the key `_exp`.

  **Behaviour change.** `memoryStore` copies records on the way in and out (mutating a verified `metadata` no longer rewrites the stored token) and no longer evicts the oldest live token at `maxEntries`: expired entries are dropped first, and if the store is still full `set` throws `STORE_FULL` (`err.code`, HTTP 503). Callers that relied on silent FIFO eviction must raise `maxEntries` or use `redisStore`.
- 3cb5602: Bound and check the inputs of token creation and lookup, and report `exp` / `iat` from introspection.

  **Breaking changes**

  - **Breaking:** `now` in `create` and `verify` must be a finite number of milliseconds when given, else `INVALID_ARGUMENT`. A `NaN`, `null` or string `now` used to be accepted and disabled the expiry check (`exp <= NaN` is never true; a string concatenated into `_exp`).
  - **Breaking:** `hashAlgo` must be `'sha256'`, `'sha384'` or `'sha512'` in `create`, `verify`, `revoke` and both handlers (checked when the handler is built), else `INVALID_ARGUMENT`. md5 and sha1 used to be accepted.
  - **Breaking:** `generate` refuses `bytes` above 128 and an alphanumeric `length` above 256 with `INVALID_ARGUMENT`; a huge value used to fail with a raw `ERR_STRING_TOO_LONG`. `create` refuses a token longer than 512 characters (a long `prefix`, `version` or `type`).
  - **Breaking:** `create` reserves the metadata key `_iat` as it already reserved `_exp`.
  - **Behaviour change:** `verify` treats a record whose `_exp` is present but not a finite number (`null`, a string) as expired (`not_found`).
  - **Behaviour change:** `verify` answers `not_found` and `revoke` answers `false` for a token longer than 512 characters, without hashing it or calling the store.
  - **Behaviour change:** `create` stores the issue time in `_iat`, and the introspection reply of an active token adds `exp` and `iat` (seconds since epoch, RFC 7662 §2.2) from the record. They take precedence over metadata keys of the same name. Records written by an earlier version report `exp` only.
- 52c3a1d: Store factories refuse unknown options.

  - **Breaking:** `memoryStore(options)` and `redisStore(client, options)` throw `INVALID_ARGUMENT` for an option name they do not take, and for an `options` argument that is not an object. The error names the unknown key and lists the valid ones (`redisStore`: `keyPrefix`; `memoryStore`: `maxEntries`, `sweepMs`). Before, an unknown key was ignored: `redisStore(client, { prefix: 'app1:' })` kept the default key prefix, so two applications that each set their own `prefix` shared one key space on the same Redis.
  - The memory store's `STORE_FULL` and validation messages name `maxEntries`, the option it takes, instead of `maxKeys`.
- c7599f3: Stores: supported Redis clients, sweep interval and durations.

  **Breaking changes**

  - **Breaking:** the Redis store refuses a client that is neither ioredis (`Redis` or `Cluster`) nor node-redis (`createClient` or `createCluster`) when it is created. Other clients, such as `@upstash/redis`, were driven with node-redis option shapes they ignore: TTLs were dropped and `SET NX` claims could be won twice. They are no longer described as supported.
  - **Behaviour change:** when a method of a custom store throws synchronously, the call now rejects instead of throwing before it returns a promise.
  - **Breaking:** the memory store refuses a `sweepMs` below 1000 with `INVALID_ARGUMENT`.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - A sweep that throws no longer ends the process; the error is dropped and the next sweep runs.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- 9d56ecb: The memory stores reject invalid `sweepMs` (and, for magic-link, `maxRecords`) values with the package error instead of
  accepting them: `sweepMs: 0` used to start a 1 ms timer and `maxRecords: 0` refused every link.

  `@exortek/opaque`: the memory store now also exposes `_stop()`, the name the other packages use. `stop()` keeps working.
- 22969f5: `listPendingForEmail` and opaque `verify` accept `now`, the testing clock override the neighbouring functions already
  take.
- 1b4c418: New `ErrorCode.STORE_ERROR` (500). Redis store: a failing Redis command is now `OpaqueError` `STORE_ERROR` (driver error on `cause`) instead of the raw driver error.

### Patch Changes

- 10d2857: Type declarations only: references to types that did not exist now point at real ones, so they no longer resolve to `any`.
  No runtime change.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- eb14065: Declare `ioredis` and `redis` as optional peer dependencies (the Redis stores accept either client) and export `./package.json`, matching `@exortek/session` and `@exortek/paseto`.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- Updated dependencies
  - @exortek/crypto@3.0.0

## 2.0.0

### Major Changes

- d370002: - Tokens are random-only with ≥ 128 bits: `ulid` and `uuid7` are refused (consecutive ULID tokens differed only in their last character), byte generators need `bytes ≥ 16`, `alphanumeric` needs `length ≥ 22`.
  - `create()` requires `expiresIn` (`null` for a deliberately non-expiring token) instead of silently minting an immortal one.
  - `introspectionHandler` requires an `authorize(req)` hook and answers `401 invalid_client` without it (RFC 7662 §2.1); `revocationHandler` accepts the hook optionally.
  - The memory store is bounded (`maxEntries`, default 100,000).
  
  **Migration:** switch `ulid` / `uuid7` tokens to `hex` / `base64url` / `base58` / `crockford` / `uuid4`, pass `expiresIn` to `create()`, and give `introspectionHandler` an `authorize` hook.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- Updated dependencies [ef623b3]
  - @exortek/crypto@2.0.0

## 1.0.4

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

- e9fc662: Publish sanctioned cross-package edges with a `workspace:^` range instead of `workspace:*`. The exact pin
  forced an exact `@exortek/crypto` (and, for passkey, `@exortek/challenge`) version into consumer trees, which could
  duplicate a copy of the dependency; the caret range dedupes to a single shared install. Aligns both manifests with the
  range policy in `AGENTS.md`.
- Updated dependencies [89aea87]
  - @exortek/crypto@1.1.1

## 1.0.3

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

- Updated dependencies [b827c5c]
- Updated dependencies [b9e0647]
- Updated dependencies [0a94f13]
  - @exortek/crypto@1.1.0

## 1.0.2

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

## 1.0.1

### Patch Changes

- 69b2723: Hardening + handler refactor for the RFC 7662 / RFC 7009 endpoints.

  **BREAKING (handler shape).** Landing four days after 1.0.0 with no known external consumers of the old shape, so this
  stays a patch.

  - `introspectionHandler` and `revocationHandler` now return `{ status, body, headers }` instead of writing directly to
    the response. The caller writes the response themselves — `res.set(headers).status(status).json(body)` on Express,
    `reply.headers(headers).code(status)` + `return body` on Fastify — so they can add CORS, envelope the body, log, or
    unit-test without a fake response object. Returned headers already include the RFC-recommended defaults
    (`Content-Type: application/json`, `Cache-Control: no-store`, `Pragma: no-cache` — RFC 6749 §5.1).
  - `revocationHandler` now correctly returns `200 {}` — RFC 7009 §2.2 requires `200 OK` for both a successful revoke
    AND an invalid token ("invalid tokens do not cause an error response since the client cannot handle such an error in
    a reasonable way"). The previous 204 was spec-noncompliant.

  **Fixes.**

  - No-oracle contract holds under store failure: both handlers wrap `store.get` / `store.delete` in try/catch and
    return the same no-oracle default rather than surfacing a stack-trace 500.
  - New `HandlerOptions.onError?: (err) => void` so the app can still log the failure.
  - `create({ expiresIn })` parses the duration once and forwards the ms value to the store, removing drift between the
    returned `expiresAt` and the store's TTL.
  - `customStore` normalises non-void `set` returns (a native `Map.set` returns the Map — no longer leaks as
    `Promise<Map>`).
  - Example servers only echo `err.message` for `OpaqueError`; anything else rethrows to the framework's error handler.

  **Additions.**

  - `memoryStore().stop()` is now public (was underscore-prefixed `_stop`), for graceful shutdown / per-request stores
    in tests.

  **Docs / tests.**

  - Disambiguation banner: this package is opaque **reference tokens** (RFC 6749 §1.4 / RFC 7662), not the OPAQUE PAKE
    protocol.
  - Both endpoints MUST be authenticated (RFC 7662 §2.1 / RFC 7009 §2.1) — README, introspection docs, and compliance
    mapping now say so with a minimal `express-basic-auth` gate example.
  - Metadata is echoed verbatim by introspection; steer callers to RFC 7662 §2.2 claim names, away from PII/secrets.
  - Wire-format note: handler reads a parsed JSON body; how to accept form-encoded input (Express
    `express.urlencoded()`, Fastify `@fastify/formbody`).
  - CHANGELOG for 1.0.0 completed to list the full exported surface (`OpaqueError`, `ErrorCode`, HTTP handlers,
    `/stores` subpath).
  - New tests: non-default `hashAlgo` round-trip, `create` returns `hash === hashFn(token)`, store keys are hashes (not
    raw tokens), handler returns 200 `{ active: false }` under a throwing store, `tokenField: 'access_token'`
    custom-field flow, headers isolation per call.

## 1.0.0

### Major Changes

- 227abe3: Initial release. Opaque reference tokens for Node.js 22+ — random, unstructured tokens with no embedded
  payload.

  - Core API: `generate` / `create` / `verify` / `revoke` / `mask`
  - Errors: `OpaqueError`, `ErrorCode`
  - HTTP handlers: `introspectionHandler` (RFC 7662), `revocationHandler` (RFC 7009), framework-agnostic (raw Node,
    Express, Fastify)
  - Subpath `@exortek/opaque/stores`: `memoryStore`, `redisStore`, `customStore` (validates a user-supplied
    `OpaqueStore` implementation at construction time)
  - Zero non-`@exortek/*` runtime dependencies
