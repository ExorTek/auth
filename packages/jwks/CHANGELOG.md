# @exortek/jwks

## 2.1.0

### Minor Changes

- 92a8550: `createRemoteJWKS` now accepts an optional `fetch` function to override the global `fetch` implementation (for custom transports, DNS-pinned agents, or tests).

## 2.0.0

First release of the 2.x line. It collects every change since 1.1.2; upgrade notes: https://auth.memet.dev/jwks/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- a02998e: A missing key now reports `KEY_NOT_FOUND`, the code `@exortek/jws`, `jwt` and
  `jwe` already use, instead of `KID_NOT_FOUND`.

  Migration: code that compares against `ErrorCode.KID_NOT_FOUND` keeps working
  (it is now a deprecated alias). Code that compares against the string
  `'KID_NOT_FOUND'` must use `'KEY_NOT_FOUND'`.
- 74edc61: Security: the remote resolver no longer lets an encryption-only key verify signatures. A JWK whose `use` is not `sig`, or whose `key_ops` lacks `verify`, is refused with `KID_NOT_FOUND`. **Behaviour change:** sets that relied on such a key for verification must publish it with `use: "sig"` (or no `use`).

  Feature: keys without a `kid` and duplicate `kid`s are now kept. A token without `kid` must declare `alg` and is accepted only when exactly one key matches; duplicate kids are disambiguated by `alg`, and any remaining ambiguity is refused rather than guessed.
- 9e107ff: **Behaviour change.** A local key set now defaults a generated key's `kid` to its RFC 7638 thumbprint instead of `alg-<time>-<counter>`, which two instances could mint for different keys. `addKey` checks the key at once (valid private JWK, `use` absent or `sig`, `alg` that fits the key type and curve) and throws `INVALID_ARGUMENT`, instead of publishing a bad key that only failed at first `resolve`. A key whose `alg` differs from the token's is reported as the new `ALG_MISMATCH` code (401) instead of `KID_NOT_FOUND`.
- 97e21ac: Gate every fetch, keep keys through a failed reload, keep secrets out of errors, and agree on curves with jwk.

  - **Breaking:** `allowHost` is awaited before every fetch and only `true` passes; an async gate used to pass every host (a Promise is truthy), and a truthy non-boolean or a throwing gate now refuses (`INVALID_ARGUMENT`).
  - **Breaking:** a URI with a username or password is refused at creation (`INVALID_ARGUMENT`; use `options.headers`). Such a URI never worked and put the secret into every error.
  - **Breaking:** `maxResponseSize` and `timeout` must be positive integers, `cooldownMs` and `maxCacheKeys` non-negative integers, and `cacheTtl`, `maxStale`, `gracePeriod` non-negative durations (`INVALID_ARGUMENT`). A string limit switched the cap off.
  - **Breaking:** a remote key that validates but cannot be imported is `JwksError` `KEY_NOT_FOUND` with `cause` (was a raw `JwkError`), is dropped from the cache and reported to `onInvalidKey`; an error thrown by `onInvalidKey` no longer replaces it.
  - **Breaking:** the local key set's `resolve()` refuses keys that are not for signature verification (`use` / `key_ops`), and key generation and `rotate` refuse a curve outside the alg's list (ES256 + P-384); `addKey` accepts Ed448 for EdDSA.
  - **Behaviour change:** `reload()` keeps the working key set until the new fetch succeeds; it used to drop it first, so a failed reload failed every verification for at least `cooldownMs`.
  - **Behaviour change:** `FETCH_FAILED` carries the original error as `cause`; the message no longer includes its text (Node puts the full URL there).
  - The remote key set is indexed by `kid` once per fetch.
- c7599f3: Remote key sets: fetch limits.

  **Breaking changes**

  - **Breaking:** `createRemoteJWKS` refuses `timeout: 0`, `maxResponseSize: 0` and a `timeout` above 2147483647 ms with `INVALID_ARGUMENT`. A 0 ms timeout aborted every fetch and a 0-byte cap refused every body.
  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - A `304` from the key set endpoint is no longer described as a redirect in the `FETCH_FAILED` message, and a key set served with a UTF-8 byte order mark now parses.
  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.

### Minor Changes

- 4ff4d2d: Security: a remote JWKS no longer serves an expired key set after a failed refetch unless `staleWhileError` is set. Previously, with the default `staleWhileError: false`, calls inside `cooldownMs` after a failed refetch were verified against the expired cache, so a rotated-out key kept working while the endpoint was unreachable. Those calls now fail with `FETCH_FAILED`. New `maxStale` option bounds how long past `cacheTtl` stale keys may be served with `staleWhileError: true` (default unbounded, the previous behaviour).

### Patch Changes

- a9280c8: Docs: every resolver sample passes the `alg` allowlist. The README quick start and the integration sample called `verify(token, resolver)` without options, which `@exortek/jwt` refuses with `MISSING_ALG_ALLOWLIST`; they now call `verify(token, resolver, { alg: ['ES256'] })`, and the integration sample signs with an `expiresIn`. The JSDoc of `createRemoteJWKS` and `resolve` describes the same three-argument call.
- 37bce37: Local key set: `rotate()` no longer leaves a window with no signing key, and refuses a duplicate `kid`.

  - `rotate()` used to retire the active key before generating its replacement. While generation ran, `getSigningKey(alg)` returned `null`, so signing failed during every rotation. If generation failed, no active key remained, and after the grace period the old key was swept and existing tokens stopped verifying. The replacement is now generated first, and the old key is retired only once it exists.
  - `rotate({ alg, kid })` with a `kid` that is already in the set now throws `INVALID_ARGUMENT`, as `addKey()` already did. Two keys under one `kid` made resolvers refuse every token carrying it.
- b26cc2c: Fix the `resolver` usage example in the `@exortek/jwks` remote resolver docs, which showed a `jws.verify` call shape that does not exist, and list the JSON serialization in the `@exortek/jwe` package description.
- 9e107ff: Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
- c14ef33: `createRemoteJWKS` throws `JwksError` with code `INVALID_ARGUMENT` for an unparsable URI instead of a raw `TypeError` (`ERR_INVALID_URL`). The original error is kept as `cause`.
- 8e7a8b9: `rotate` keeps the `use` of the key it retires instead of always writing `sig`. `createLocalKeySet` and `rotate` accept `ES256K` (secp256k1), which `jws` and `jwt` already sign with.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 1429acb: README corrections, no code change:

  - jws: resolver samples throw `KEY_NOT_FOUND` on a miss (a resolver that returns `undefined` fails with `INVALID_KEY`), `{ kid, key }` key-array entries are shown, and ECDSA's raw R‖S format cites RFC 7518 §3.4.
  - jwe: the durations note no longer sits inside the quick-start code fence, the error list includes `INVALID_ARGUMENT`, and the Node.js floor reads 22.10.
  - paseto: the token-pair samples reuse one access key for `create` and `rotate`, the `complete: true` footer sample says the footer is a string, the error list includes `INVALID_KEY_PURPOSE`, and the API is described as synchronous (only `tokenPair` returns promises).
  - jwt: the module table lists `verifyAccess` and the store factories, and the resolver-error sample imports and builds what it uses.
  - jwks: every `staleWhileError` sample sets `maxStale`, and the `cache` option is documented.
  - jwk: the quick start states the `generate('oct')` result shape; the post-quantum section no longer predicts Node.js versions.
- 1429acb: Declarations: export the type names the documentation uses from each package root, and stop typing `jwtId: false` as valid.

  - `@exortek/jwt` exports `SignResultMeta`. `SignOptions.jwtId` is `true | { size, encoding } | () => string`: `false` type-checked but threw `INVALID_PAYLOAD` at runtime; leave the option out for no `jti`.
  - `@exortek/jwk` exports `GeneratedSecretKey`, the result of `generate('oct')`.
  - `@exortek/jwks` exports `KeySpec`, `LocalKeySet`, `LocalKeySetOptions`, `KeyEntry`, `RotateOptions`, `HandlerOptions`, `RemoteJWKSOptions` and the new `RemoteResolver` from the package root. The remote resolver's header is typed `{ kid?, alg? }`, since a token without `kid` resolves by `alg`.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.
- Updated dependencies
  - @exortek/jwk@2.0.0

## 1.1.2

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 3b047e7: - The remote resolver's `alg` cross-check now also applies to a key found by a kid-miss refetch.
  - Local key sets import each key once instead of on every resolve.
- 9953042: - Remote metadata fetches (JWKS, OAuth token / userinfo / discovery, OIDC end-session discovery) now keep one timeout over the request **and** the response body. Before, the timer stopped once the headers arrived, so an endpoint that stalled the body held the caller indefinitely.
  - Response bodies are size-capped while they stream rather than after they are fully buffered. OIDC end-session discovery is capped at 1 MB and its per-issuer cache keeps at most 100 issuers.
  - jwks: transport failures other than a timeout (DNS, connection reset) now surface as `FETCH_FAILED` instead of a raw `TypeError`.
- Updated dependencies [3b047e7]
  - @exortek/jwk@1.0.5

## 1.1.1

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
  - @exortek/jwk@1.0.4

## 1.1.0

### Minor Changes

- b4dab8a: Let a deployment constrain which hosts the authorization server will fetch a client's `jwks_uri` from.

  A client's `jwks_uri` is client-supplied, and the server fetches it when verifying `private_key_jwt` client assertions
  and JAR request objects. Under dynamic client registration the value is chosen by whoever registered, so the
  destination is worth constraining.

  `createServer` accepts `security.allowJwksHost`, a predicate receiving the hostname and parsed URL; returning `false`
  refuses the URI. `createRemoteJWKS` gains the same hook as `allowHost`. Both are optional and unset by default —
  existing behaviour is unchanged.

  Recommended wherever `registration` is enabled.

### Patch Changes

- 8097e69: Enforce `maxResponseSize` while the JWKS response is read, rather than after.

  The limit was checked against the `Content-Length` header and then again once the body had been read in full. A
  response that omits the header — any chunked reply — skipped the first check, so the entire body was already buffered
  by the time the second one ran and the limit had no effect on what was allocated. The body is now read incrementally
  and abandoned as soon as it crosses the limit.

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- 0a94f13: Smaller bundles — the internal argument-guard helpers are now tree-shakeable.

  Each package bundles the guard helpers it uses. They were previously built as one object holding all fourteen, which a
  bundler cannot take apart, so every package shipped all of them regardless of how many it called. They are now
  individually importable, and each package pulls in only what it uses.

  No API change: the errors, codes and messages raised by argument validation are identical. Published bundles shrink by
  roughly 7-18% depending on the package.

- Updated dependencies [b9e0647]
- Updated dependencies [0a94f13]
  - @exortek/jwk@1.0.3

## 1.0.4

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

## 1.0.3

### Patch Changes

- 40fc707: Fix `createLocalKeySet().handler()` throwing on Fastify — it called `res.writeHead`/`res.end` directly, which
  works for Express and raw Node but not Fastify, where the second handler argument is a `Reply` wrapper rather than the
  raw `ServerResponse`. Now unwraps `reply.raw` when present.

## 1.0.2

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.
- Updated dependencies [689cf87]
  - @exortek/jwk@1.0.2

## 1.0.1

### Patch Changes

- 48f1b5e: Fix `cache:false` silently caching forever, harden remote fetch against SSRF (disable redirects, cap response
  at `maxResponseSize`), and fix abort-listener leak on long-lived resolvers by using `AbortSignal.any()`.

## 1.0.0

### Major Changes

- bb61d62: Initial release — JSON Web Key Set (RFC 7517 §5) for Node.js 22+.

  **Local key set** (`@exortek/jwks/local`):
  - `createLocalKeySet(specs, options?)` — generate EC/RSA/OKP keys, zero-downtime rotation with configurable grace
    period, `toJSON()` for public JWKS, `getSigningKey(alg?)`, `addKey(jwk)` with duplicate-kid guard, `resolve(header)`
    with alg cross-check.
  - `handler(options?)` — HTTP handler for `/.well-known/jwks.json` using Node.js `writeHead`/`end` API (works on raw
    Node, Express, Fastify). Configurable `Cache-Control`.

  **Remote JWKS** (`@exortek/jwks/remote`):
  - `createRemoteJWKS(uri, options?)` — fetch, cache, and resolve keys from a remote JWKS endpoint. URI protocol
    whitelist (SSRF defense), kid-miss refetch with cooldown, concurrent fetch coalescing, LRU eviction for KeyObject
    cache. `reload()` and `cachedKids()` helpers.
  - `staleWhileError` option — serve stale cached keys when refetch fails.
  - `signal` option — caller-provided `AbortSignal` forwarded to fetch.
  - `onInvalidKey(header, error)` callback — fires on kid-not-found or alg mismatch for logging/metrics.

  **Resolver pattern**: both local and remote expose `async (header) => KeyObject`, compatible with `@exortek/jwt`
  verify and `@exortek/jws` verify.
