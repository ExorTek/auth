# @exortek/password

## 3.2.0

### Minor Changes

- eeadb47: The Unicode normalisation applied before hashing is now an option: `normalize: 'NFKC' | 'NFC' | false` on `hash` and `verify` of every algorithm, the cross-algorithm `verify` and `constantTimeVerify`, `createPepper` and `createHistory`. NFKC stays the default, so existing hashes verify unchanged. `'NFC'` is the form NIST SP 800-63B-4 §3.1.1.2 names, and `false` hashes the password as received (OWASP ASVS 5.0 V6.2.8). A hash verifies only under the form it was minted with, so pass the same value to hash and verify. Any other value throws `INVALID_ARGUMENT`.

## 3.1.0

### Minor Changes

- 2fda7af: `policy()` now skips `userInfo` entries shorter than 3 characters (matching `strength()`) instead of throwing `INVALID_ARGUMENT`.

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/password/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- d9cdb54: Internal helpers are no longer exported from public subpaths. They were never
  documented as API.

  - `@exortek/otp/hotp` no longer exports `_hotpFromKey` or `_verifyHotpForward`.
    The subpath exports `hotp`, `verifyHotp` and `resynchronize`.
  - `@exortek/password/bcrypt` no longer exports `preparePasswordForBcrypt`.
- 5095d43: **Behaviour change:** `generate()` now rejects a `length` below 8 with `INVALID_ARGUMENT`. Calls such as `generate({ length: 6 })` used to succeed and now throw. If you really need a shorter string, pass `allowShort: true`, which allows lengths down to 1.
- 452df30: The HIBP client reads the response through a size-capped fetch (`maxBytes`, default 256 KiB, deadline over the body, no redirects), requires an `https:` endpoint unless `allowInsecureEndpoint: true`, and hashes the NFKC-normalised password like `hash()` does. **Behaviour change:** an `http:` endpoint now throws `INVALID_ARGUMENT` at `createHibpClient`; and a password with a NUL byte or over the length cap throws instead of being checked as-is.
- 452df30: **Behaviour change.** `presets.interactive` uses argon2id `timeCost: 3` and scrypt `p: 3`, the OWASP equivalents of the default parameters at lower memory (it had 2 and 1). `passphrase()` defaults to 8 words (64 bits) instead of 6 (48 bits). Existing hashes still verify; `needsRehash` with the preset's params flags old ones.
- 3cb5602: Bound the work password hashing does under load, refuse weak and mistyped configuration instead of ignoring it, and make `policy()` reject common passwords by default.

  **Breaking changes**

  - **Breaking:** every `hash`, `verify`, `constantTimeVerify` and `createHistory().isReused` call runs its backend through a concurrency limiter. The default, shared by the process, runs at most `max(1, UV_THREADPOOL_SIZE − 1)` scrypt / PBKDF2 / argon2 calls and one bcryptjs call at once, with 256 callers waiting per backend; past that the call rejects with `QUEUE_FULL` (503) instead of resolving. Pass `limiter` (for example `createLimiter()`) to set your own numbers, or `limiter: false` to run unlimited as before. A `limiter` that is neither a function nor `false` throws `INVALID_ARGUMENT`. Without it, a login burst took every libuv thread (and 128 MiB per default scrypt call), or stalled the event loop with bcryptjs.
  - **Breaking:** `hash()` refuses parameters below a floor with `INVALID_ARGUMENT` naming it: PBKDF2 under 100,000 (SHA-256) / 50,000 (SHA-512) iterations, scrypt `N` under 2^14 or `128·N·r` under 16 MiB, argon2 `memoryCost` under 7168 KiB, bcrypt under 10 rounds, a salt under 16 bytes. `allowWeakParams: true` mints anyway, for tests and known-answer vectors. Verify has no floors.
  - **Breaking:** `policy()` rejects common passwords by default with a new `common-password` violation: entries of the bundled list (also through l33t spellings and with a trailing year, digits or symbols) and passwords made almost entirely of repeated, sequential or keyboard-walk characters. `rejectCommon: false` turns it off.
  - **Breaking:** `policy()` validates its rules before the password. A non-integer or out-of-range `minLength` / `maxLength` / `requireMinScore`, a non-boolean `rejectCommon`, a non-array or unknown `requireClasses`, a non-array `denyList` / `userInfo`, or an entry that is not a string of at least 3 characters throws `INVALID_ARGUMENT` instead of turning the rule off. `null` / `undefined` `userInfo` entries are skipped.
  - **Breaking:** an unknown bcrypt `mode` (on `bcrypt.verify`, `bcrypt.verifyDetailed`, `bcrypt.hash`) or `bcryptMode` (on `verify`, `constantTimeVerify`) throws `INVALID_ARGUMENT`, before the stored hash is looked at. It used to verify as `false`, and `hash` ignored it for short passwords.
  - **Breaking:** `constantTimeVerify` validates `options.decoy` before it looks at the stored hash: anything other than a hash string this package can verify, or `{ algorithm, params }` with a supported algorithm and an object `params`, throws `INVALID_ARGUMENT` for every user. It used to throw only on the unknown-user path, which made a typo a user-enumeration oracle.
  - **Behaviour change:** `constantTimeVerify` runs the decoy when the stored hash parses but is refused before the KDF (cost above the limits, malformed parameters). Those rows returned at once and could be told apart by timing.
  - **Behaviour change:** the first stored hash refused for its cost emits one process warning, code `EXORTEK_PASSWORD_OVER_LIMIT`, naming the limit. `needsRehash` returns `true` for a hash above the active limits and takes `limits`.
  - **Behaviour change:** `policy()` counts `minLength` in Unicode code points (six emoji no longer pass `minLength: 12`). `maxLength` stays in UTF-8 bytes.
  - **Behaviour change:** `policy()` returns `{ valid: false, violations: ['too-long'] }` for input longer than `maxLength` without normalising or scoring it, and never runs the strength estimate once `too-long` is set. `strength()` returns score 0 with a new `too-long` weakness for input over 1024 characters without scanning it.
  - **Behaviour change:** `userInfo` in `policy()` and `strength()` is also matched through l33t spellings (`4l1c3` contains `alice`).
  - **Behaviour change:** bcrypt `mode` / `bcryptMode` accepts a list tried in order, e.g. `['prehash-v2', 'truncate']` while a table holds both imported and own hashes; `bcrypt.verifyDetailed` returns the `mode` that matched and `needsRehash: true` when it was not the first.

  **Fixes**

  - A `limits` member set to `undefined` (a limit read from unset configuration) removed that ceiling, so a stored `$2b$31$` hash hung the process; it now keeps the default. Inherited names such as `constructor` are rejected, and a ceiling that is not a finite number fails closed.
  - bcrypt `truncate` mode cut the UTF-8 bytes at 72 and decoded them, turning a character split at the boundary into U+FFFD; foreign hashes of such passwords never verified. The whole input now goes to bcryptjs, which truncates itself.
  - `strength()` and `policy()` no longer spend event-loop time proportional to an oversized input (about 240 ms for 1 MB).
  - A HIBP response line that matches the password's suffix but carries a count that is not plain digits is treated as pwned (`count: 1`) instead of being read leniently or as not pwned.
  - A stored hash is parsed once per `verify` / `constantTimeVerify` call instead of up to three times; the optional-peer loader is shared by argon2 and bcrypt.
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- 452df30: bcrypt gains `mode: 'prehash-v2'`, now the default for `hash`. For passwords over 72 bytes it pre-hashes with a keyed, domain-separated HMAC-SHA-256 instead of plain SHA-256, so `base64(sha256(password))` — obtainable from any unsalted SHA-256 breach corpus — no longer logs in as that user. Existing long-password hashes (`mode: 'prehash'`) keep verifying: with no `mode`, `verify` tries v2 then legacy. The new `bcrypt.verifyDetailed` returns `{ valid, needsRehash }`, where `needsRehash` is `true` when only the legacy form matched, so a login handler can re-hash on the spot. Presets now use `prehash-v2`.
- 452df30: Binary (`Buffer` / `Uint8Array`) passwords must now be valid UTF-8. Before, invalid bytes were silently replaced with U+FFFD, so distinct byte strings such as `ff 41 42 43` and `fe 41 42 43` produced the same hash. Invalid input now throws `INVALID_ARGUMENT`; hex- or base64-encode binary secrets into a string first.
- 452df30: `constantTimeVerify` now accepts `options.decoy` (`{ algorithm, params }` or a ready hash) and `createDecoy(algorithm, params)` pre-mints a cached decoy, so unknown users cost what your real hashes cost.

  Security: the decoy used to be scrypt at default parameters whatever you stored, so with argon2id or bcrypt the "unknown user" path was measurably faster or slower and revealed which accounts exist. A stored value that is non-empty but not a recognised hash (a `!`-locked or legacy row) used to return after about 0 ms; it now runs the decoy too. Without `options.decoy` the scrypt default is kept for compatibility and a one-time `EXORTEK_PASSWORD_DECOY` process warning explains the mismatch. Pass `decoy` to silence it.
- 5095d43: `hash()` now rejects options that `verify()` would always refuse. Before, such a call stored a hash that failed every later login. All four algorithms throw `INVALID_ARGUMENT` when the output length (`keyLength` / `hashLength`) is outside 16 to 64 bytes, when a cost parameter is above the verify ceilings, or when scrypt's `r` or `p` is above 32.

  `hash()` also accepts a new `limits` option, with the same shape as `verify()`'s. If you mint hashes heavier than the default ceilings, pass the same `limits` to `hash()` and `verify()`. Decoys for `constantTimeVerify` are minted without the ceilings, so an unknown user never gets an error where a known one gets `false`.
- 452df30: `needsRehash(stored)` without `options.target` now keeps the stored hash's own algorithm and only compares parameters against the current defaults. Before, the target silently defaulted to `'scrypt'`, so every argon2id, bcrypt or PBKDF2 user was flagged on every login (and re-hashing with scrypt quietly migrated them away). Pass `{ target }` to plan a cross-algorithm migration.
- c3e1b00: `strength` now recognises weak patterns, so **scores for such passwords drop**: entries of a bundled 10,000-password list (SecLists, MIT), their l33t spellings and word + year / digit / symbol variants, keyboard walks, and repeated blocks. `policy({ requireMinScore })` and `assertPolicy` use the same score and may now reject passwords they accepted before. The result shape is unchanged; `weaknesses` can additionally contain `keyboard-walk`, `common-password`, `common-password-substitution` and `common-password-suffix`, and `entropyBits` is lower for patterned input.
- 452df30: Verify-side cost ceilings for stored hashes are tighter and configurable. A poisoned row used to cost one login attempt up to ~80 s of bcrypt (rounds 20), ~5 s of PBKDF2 (10M iterations), ~10 s of scrypt, or 1 GiB of Argon2 memory. New defaults: bcrypt rounds ≤ 16, PBKDF2 ≤ 2M (SHA-256) / 1.5M (SHA-512), scrypt `128·N·r` ≤ 512 MiB and `p` ≤ 4, Argon2 `m` ≤ 256 MiB, `t` ≤ 6, `p` ≤ 8. Stored hashes above them now return `false` without doing the work. Pass `verify(pw, hash, { limits })` (also `constantTimeVerify` and `createHistory({ limits })`) to raise or lower any ceiling. Hashes this package mints at its own defaults and presets verify as before.

### Patch Changes

- 9e107ff: Error messages for a failed JWKS fetch name only the origin and path of the endpoint. Credentials (`user:pass@`) and the query string, where tokens tend to live, no longer end up in logs. The same redaction now applies to the other packages that fetch through the shared capped fetch (OAuth 2.0 / OIDC discovery, the Have I Been Pwned lookup).
- 7849626: `createLimiter` no longer runs more tasks than `concurrency`. A queued task now takes over the freed slot directly, so a caller arriving between the release and the waiter resuming can no longer start a second task.
- 452df30: `password.generate` refuses an alphabet that repeats a character (the draw was skewed) and samples whole code points instead of splitting astral characters into lone surrogates. `backupCodes` refuses alphabets containing whitespace, `-` or lower-case letters, which normalisation rewrites, so such codes could never be redeemed.
- 325bb39: The built-in passphrase word list had 255 words instead of 256. It now has 256, so each word carries the full 8 bits
  and the default 8-word phrase 64 bits.
- 452df30: `passphrase({ wordList })` now validates a custom list: every entry must be a non-empty string and the list must be unique, otherwise `INVALID_ARGUMENT`. Before, an empty word crashed `capitalize` with a raw `TypeError`, and duplicates silently lowered the entropy implied by the list size.
- 452df30: `policy()` measures `maxLength` in UTF-8 bytes, the unit `hash()` caps, and reports two new violations, `whitespace-only` and `control-characters`. Before, 1024 two-byte characters or a NUL byte passed the policy and `hash()` then threw.
- e12243f: The missing-`argon2` error message and the module docs now show an import that exists: `import * as scrypt from '@exortek/password/scrypt'`.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 97e21ac: Follow the hardened JOSE packages.

  oauth2 and oidc now require `@exortek/jwt`, `@exortek/jws`, `@exortek/jwe`, `@exortek/jwk`, `@exortek/jwks` and `@exortek/paseto` at their new majors; an application that imports an older major of one of them directly ends up with two copies, and `instanceof` checks fail across them. Behaviour is kept where these packages had their own rule: client assertions and request objects still answer "must set exp" for a missing `exp`, and a logout `id_token_hint` without `exp` is still accepted.

  oauth2 and password: a failed network request (JWKS, discovery, the HIBP range API) no longer appends the underlying error text to the message, since Node includes the full request URL there; the original error is available as `cause`. oauth2's `allowJwksHost` gate is now awaited before every JWKS fetch, so an async gate works and only `true` passes.
- 52c3a1d: README: `needsRehash` without `target` keeps the stored hash's own algorithm (the `scrypt` default ended in 3.0.0); password normalisation (NFKC) cannot be turned off, and the `{ normalize: false }` option it described never existed; corrected `PASSWORD_TOO_LONG` details, the bcrypt pre-hash wording and the password-history sample.
- c7599f3: The fetch helper behind the breached-password lookup refuses a fetch limit that would switch its guard off, and no longer reports a `304` response as a redirect. `createHibpClient` already validated `endpoint`, `maxBytes` and `timeoutMs`, so its options are unaffected.

  The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 2.0.0

### Major Changes

- d370002: - `verify` bounds the cost a stored hash can demand: scrypt `128·N·r` ≤ 1 GiB and `128·N·r·p` ≤ 4 GiB, Argon2 `m` ≤ 1 GiB / `t` ≤ 10 / `p` ≤ 16, digests 16–64 bytes; scrypt / PBKDF2 return `false` instead of throwing on parameters node:crypto rejects.
  - `pepper.wrap` normalizes the password (NFKC, NUL check, length cap) before the HMAC, like the unpeppered path; `wrapAll` also yields the legacy raw-input digest.
  - The password length cap is applied before Unicode normalization.
  
  **Migration:** if you verify peppered hashes with `wrap` (not `wrapAll`), switch to `wrapAll` until users with non-ASCII passwords have been rehashed — their pre-upgrade hashes match only the legacy candidate.

### Minor Changes

- 9953042: - New `createLimiter({ concurrency, maxQueue })` limits how many password hashes run at once, so a login burst cannot take every libuv threadpool thread away from `fs` and DNS. Calls beyond the limit wait in a queue. Once `maxQueue` calls are waiting, further calls reject with the new `QUEUE_FULL` error code (HTTP 503).

## 1.1.5

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.1.4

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

## 1.1.3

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

## 1.1.2

### Patch Changes

- 7c0a25a: Fix JSDoc on `strength()`/`PolicyRules.denyList` that incorrectly claimed a built-in common-password list
  check — no such check exists (`Weakness` never included it); the real weaknesses are too-short, single-class,
  repetition, sequential, and contains-user-info. Docs-only correction, no behavior change.

## 1.1.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 1.1.0

### Minor Changes

- 48f1b5e: Remove 28 `ErrorCode` enum members that were defined but never thrown by any code path. These were
  speculative reservations — the actual failure modes use boolean returns or plain objects by design. READMEs updated to
  match.

### Patch Changes

- d28fbfb: Make `history.isReused()` constant-time — always walks all `keepLast` hashes regardless of match position,
  removing the early-return timing side-channel.

## 1.0.4

### Patch Changes

- `scrypt.verify` and `bcrypt.verify` now cap the cost parameters they read out of the stored PHC / bcrypt string,
  matching the `MAX_VERIFY_ITERATIONS` pattern already used in `pbkdf2.verify` (1.0.2). A poisoned hash — reachable via
  account-recovery import, migration tooling, or any attacker-influenced write path — could previously turn every login
  attempt into a process-wide CPU/memory DoS: `scrypt.verify` accepted `ln` up to 31 (~2 TB allocation), `bcrypt.verify`
  accepted `rounds` up to 31 (~2^31 synchronous Blowfish key-schedule iterations). Caps are independent of the hash-side
  ceiling: `scrypt.verify` rejects `ln > 24` and `r`/`p > 32`; `bcrypt.verify` rejects `rounds > 20`. Both return
  `false` instead of throwing — consistent with the existing verify-side untrusted-input contract. Every legitimate hash
  produced with OWASP-2024 defaults sits well under the guards.

## 1.0.3

### Patch Changes

- Internal refactor: errors extend the shared `BaseError`; `createPepper` config validated through
  `@exortek/shared/validate`; timing-safe compare, byte helpers, RFC 4648 §4 base64 codec, and rejection-sampling
  primitives delegate to `@exortek/shared`; argument guards bind through `@exortek/shared/asserts` via
  `internal/guards.js`. No public API change.

## 1.0.2

### Patch Changes

- bb21b15: `pbkdf2.verify` now rejects PHC hashes whose iteration count exceeds a 10-million sanity ceiling instead of
  running the derivation. A poisoned row with `i = 10^9` previously turned each login attempt into a multi-second CPU
  stall; the ceiling short-circuits that path to `false` while leaving every legitimate hash (OWASP-2024 targets 600k /
  210k) well below the guard.

## 1.0.1

### Patch Changes

- a0e4300: - **Fix TypeScript type resolution for the algorithm subpaths.**
  `@exortek/password/{scrypt,pbkdf2,argon2,bcrypt}` pointed their `types` field at `./dist/<name>.d.ts`, but `tsc`
  mirrors the source tree and actually emits at `./dist/algorithms/<name>.d.ts`. TS consumers of these subpaths got
  `Could not find a declaration file` — runtime worked, types didn't. `exports` now points at the correct nested paths.
  - Remove a dead `if (rounds < 10)` branch in `bcrypt.assertRounds` — the intended soft-warn was never implemented,
    only a comment sat there.
  - Build hygiene: `build` / `clean` now also remove `tsconfig.tsbuildinfo` so `tsc --incremental` cannot leave stale
    `.d.ts` artifacts behind.

## 1.0.0

### Major Changes

- d39d515: Initial release of `@exortek/password`.

  Four password-hashing algorithms under one coherent API — **argon2id**, **scrypt**, **bcrypt**, **PBKDF2** — with
  automatic algorithm routing on verify (bcrypt's `$2b$` format and PHC prefixes all dispatched by a single umbrella
  `password.verify`). OWASP 2024 defaults across the board, PHC string output for portability, and self-describing
  hashes so migration between algorithms is a `verify → hash → store` triangle away.

  Also ships every password-adjacent helper a backend needs:

  - **`constantTimeVerify`** — closes the classic user-enumeration side channel by running a decoy verify when the
    account doesn't exist.
  - **`needsRehash`** — cross-algorithm parameter-drift check for silent login-time migration.
  - **`strength`** — coarse 0-4 score with entropy and structural weakness flags; runs offline, no dictionary bundled.
  - **`generate`** / **`passphrase`** — CSPRNG rejection-sampling generators (no modulo bias) with Crockford / hex /
    URL-safe alphabets and a diceware-style word list.
  - **`policy`** / **`assertPolicy`** — structured rule-based validator with `denyList`, `userInfo` substring checks,
    `requireMinScore`.
  - **`createPepper`** — HMAC-based server-side pepper with **multi-secret rotation** (`wrap` for newest, `wrapAll` for
    verify-list).
  - **`createHistory`** — stateless "don't reuse the last N" helper that routes through the umbrella verify
    (mixed-algorithm history works).
  - **`createHibpClient`** — k-anonymity Have-I-Been-Pwned lookup with `Add-Padding`, injectable fetch, and `failOpen`
    for signup flows.
  - **`presets`** — `owasp2024` / `sensitive` / `interactive` / `fips` parameter bundles.
  - **PHC codec** — `parseHash` / `serialiseHash` for argon2, scrypt, pbkdf2 plus `$2b$` bcrypt.

  Peer dependencies (`argon2`, `bcryptjs`) are **optional** — the base package works with just `node:crypto` for
  scrypt + pbkdf2. Install a peer only when you need that specific algorithm; the runtime throws `MISSING_PEER_DEP` with
  an actionable install command if it isn't present.

  **135 unit tests** including PHC round-trip fuzz, RFC KAT vectors, concurrent-verify race, cross-algorithm routing,
  timing-defence smoke, and pepper-rotation flow.
