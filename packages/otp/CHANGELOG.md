# @exortek/otp

## 2.1.0

### Minor Changes

- eeadb47: New `backupPresets.strong`: 24 characters from the 30-symbol unambiguous alphabet in six groups of four, about 117.77 bits per code. At 112 bits or more, OWASP ASVS 5.0 V6.5.2 and NIST SP 800-63B-4 §3.1.2.2 accept a keyed HMAC such as `hashBackupCodes` for storage instead of a salted password hash. The default preset is unchanged.

## 2.0.0

First release of the 2.x line. It collects every change since 1.1.5; upgrade notes: https://auth.memet.dev/otp/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- d9cdb54: Internal helpers are no longer exported from public subpaths. They were never
  documented as API.

  - `@exortek/otp/hotp` no longer exports `_hotpFromKey` or `_verifyHotpForward`.
    The subpath exports `hotp`, `verifyHotp` and `resynchronize`.
  - `@exortek/password/bcrypt` no longer exports `preparePasswordForBcrypt`.
- 3cb5602: Refuse a replay store that does not keep the `{ count }` contract, validate the `timestamp` override, and name the right option when `enroll` gets a secret encoding it cannot use.

  - **Breaking:** `verifyTotp` / `verifyTotpDetailed` with `replay` throw `OtpError` `INVALID_ARGUMENT` when `replay.store.incr` resolves to anything other than `{ count: <positive integer> }`. A store that answered with a bare number, `{ value }`, a `[count, ttl]` pair, or a raw Redis client passed as the store used to leave `count` undefined, and every replay of a code was accepted without an error. A count other than 1 is a replay.
  - **Breaking:** `totp`, `verifyTotp`, `verifyTotpDetailed` and `remainingSeconds` throw `INVALID_ARGUMENT` for a `timestamp` that is not a finite number of ms in `[0, 2^53 - 1]`. A numeric string used to be coerced and accepted, `1e300` failed with a raw `RangeError`, and `remainingSeconds` returned `NaN`. `verifyTotp` also refuses a `t0` that pushes the time step past 2^53 - 1.
  - `enroll` with `secretOptions.encoding` `'hex'` or `'raw'` throws `INVALID_ARGUMENT` naming `enroll.options.secretOptions.encoding`, instead of failing inside `provisioningUri` with a message about its `secret`. Authenticator apps read base32 only; `'base32'` and `'base32padded'` work as before.
  - With `replay`, the secret is decoded once per verify instead of twice. Replay marker keys are unchanged.

### Minor Changes

- 2e349b4: `parseProvisioningUri` returns `null` when the URI carries a value the rest of
  the package would refuse: an `algorithm` other than SHA1 / SHA224 / SHA256 /
  SHA384 / SHA512, `digits` outside 6-10, `period` outside 1-3600, or a `digits`,
  `period` or `counter` that is not a plain non-negative integer. It used to
  return such values as they were (`algorithm: 'MD5'`, `digits: 99`).
- 452df30: Add hashed, single-use backup codes: `hashBackupCode`, `hashBackupCodes`, `verifyHashedBackupCode` and `consumeBackupCode`, plus `enroll({ backupCodeSecret })` returning `backupCodeHashes`.

  Security: `verifyBackupCode` only compares plaintext, so a list stored hashed (as the README advised) never matched and the easy path was to store 2FA bypass codes in clear. There was also no way to spend a code atomically; a read, verify, write sequence accepted all 20 of 20 concurrent uses of one code. `consumeBackupCode` resolves true for exactly one caller through an atomic `store.remove`. The `short`, `numeric` and `hex` presets are documented as requiring rate limiting. `verifyBackupCode` is unchanged.
- 452df30: `provisioningUri` (and `enroll`, which calls it) now throws `INVALID_ARGUMENT` for input that produced a QR code that enrols but never verifies or that spoofs an issuer: a `:` in `label` or `issuer`, a `secret` that is not base32 (so `enroll` with a non-base32 `secretOptions.encoding` now throws), `digits` outside 6-10, `period` outside 1-3600 and a negative `counter`. The `issuer` query parameter now encodes spaces as `%20` instead of `+`, which some authenticator apps displayed literally.
- 452df30: `hotp`, `verifyHotp`, `totp`, `verifyTotp` and `resynchronize` accept `encoding: 'base32' | 'hex'`. A hex secret made only of `[a-f2-7]` is also valid base32, so auto-detect derived a different key and the authenticator never matched. `generateSecret({ encoding: 'raw' })` now returns a `Buffer` (the old latin1 string was rejected by every verifier). The hex fallback of auto-detect emits a one-time process warning.
- 452df30: `decodeSecret`, and with it `hotp`, `totp`, `verifyHotp`, `verifyTotp` and `resynchronize`, now throws `INVALID_SECRET` for a key shorter than 10 bytes. Before, `'A'`, `'AA'` and an empty `Buffer` were accepted and every account with such a secret produced the same predictable code, so a truncated database column silently turned the second factor into a constant. 10 bytes keeps 80-bit legacy Google Authenticator secrets working; pass `minSecretBytes` (or `minBytes` to `decodeSecret`) to raise the floor, 16 or more is recommended for new secrets. Base32 secrets must also be canonical now: lengths that cannot come from whole bytes and non-zero trailing bits are refused, so one key no longer has several string forms.
- 452df30: Add `verifyTotpDetailed`, which returns `{ valid, counter, delta }`, and `options.afterCounter` on `verifyTotp` / `verifyTotpDetailed`. Persist the matched `counter` and pass it back as `afterCounter` to reject a reused code with no shared store (RFC 6238 §5.2). `verifyTotp` still returns a boolean.

  Security: replay protection stays opt-in, and the docs now say so. The replay guard hashed the secret's string spelling, so a lowercase or spaced form of the same secret got a different marker and bypassed it; it now hashes the decoded key bytes. A missing `replay.key` used to produce the literal key `otp:used:undefined:…` and is now an `INVALID_ARGUMENT` error, as is a `replay.store` without `incr`.
- d364506: New backup codes no longer contain `0` or `1`, so none of `0 O 1 I L U` is printed; existing codes still verify.
  The default and the `crockford`, `long` and `short` presets now draw from 30 characters instead of 32 (10 characters:
  about 49 bits, was 50).

### Patch Changes

- a9280c8: `consumeBackupCode` accepts the reply of the atomic deletes its docs recommend.

  It used to resolve `true` only when `store.remove(key, hash)` resolved exactly `true`. Redis `SREM` resolves `1` and a SQL `DELETE` reports a row count, so a store built as the docs describe deleted the hash and `consumeBackupCode` still answered `false`: the user's valid recovery code was burnt and the login refused.

  `store.remove` may now resolve `true` / `false` or the number of deleted entries (`> 0` means the code was spent). Any other reply (`undefined`, `'OK'`, a result object) throws `INVALID_ARGUMENT`, so a store with the wrong contract fails loudly instead of spending codes silently. The backup-code docs show a complete Redis store and a SQL store, and note that `key` must be a string.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 452df30: `normalizeBackupCode`, `compareBackupCode` and `verifyBackupCode` read a typed `O` as `0` and `I` / `L` as `1`, as the Crockford alphabet intends. Pass `{ crockford: false }` for a custom alphabet that uses those letters. The README no longer claims the alphabet has no `0` or `1`.
- 452df30: Fix `verifyTotp` with `options.replay` rejecting a valid code with `INVALID_SECRET` when `minSecretBytes` was lowered below the default or a non-default `encoding` was set. The replay key derivation decoded the secret without those options; it now receives the same `encoding` and `minSecretBytes` as the verify itself.
- 452df30: `password.generate` refuses an alphabet that repeats a character (the draw was skewed) and samples whole code points instead of splitting astral characters into lone surrogates. `backupCodes` refuses alphabets containing whitespace, `-` or lower-case letters, which normalisation rewrites, so such codes could never be redeemed.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- c7599f3: The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 52c3a1d: README and JSDoc: the rate-limit sample gives `verifyTotp` its own replay store (it passed `throttle.store`, which does not exist, so every verify threw); `decodeSecret`, `encoding`, `minSecretBytes` and the `Buffer` returned by `generateSecret({ encoding: 'raw' })` are documented; `verifyBackupCode` is described as comparing plaintext codes, with `hashBackupCodes` / `consumeBackupCode` for hashed storage.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 1.1.5

### Patch Changes

- d370002: The TOTP replay marker now lasts until the matched counter leaves the acceptance window; a code matched ahead of the window centre could previously be replayed after the marker expired.

## 1.1.4

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.1.3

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

## 1.1.2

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

## 1.1.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 1.1.0

### Minor Changes

- 48f1b5e: Remove 28 `ErrorCode` enum members that were defined but never thrown by any code path. These were
  speculative reservations — the actual failure modes use boolean returns or plain objects by design. READMEs updated to
  match.

## 1.0.2

### Patch Changes

- Internal refactor: errors + base32 re-export via `@exortek/shared`; backup-code alphabet from
  `@exortek/shared/crockford`; timing-safe compare + rejection sampling delegated to shared; `backupCodes` options
  validated through `@exortek/shared/validate`; argument guards bind through `@exortek/shared/asserts` via
  `internal/guards.js`. No public API change.
- docs: `verifyTotp` README now carries a prominent callout that codes remain replayable within the acceptance window
  (~90s at defaults) unless `options.replay` is wired. First-time integrators calling `verifyTotp(code, secret)` likely
  assume single-use semantics they don't actually get without the replay store; the deep-dive "Replay defense" section
  existed but nothing at the API description pointed there. No behavior change.

## 1.0.1

### Patch Changes

- f9971f1: - `verifyTotp` no longer throws for `window` values 6–10 — the symmetric skew window is scanned through a
  shared core instead of being routed through `verifyHotp`'s forward-window guard.
  - The secret is now base32-decoded once per verify/resync call instead of once per candidate counter (a
    `resynchronize` scan over 500 counters previously re-decoded the secret 500 times).
  - Build hygiene: `build` / `clean` now also remove `tsconfig.tsbuildinfo` so `tsc --incremental` cannot leave stale
    `.d.ts` artifacts behind.

## 1.0.0

### Major Changes

- Initial release. RFC 4226 HOTP + RFC 6238 TOTP for Node.js 22+ with secure defaults, tunable window / algorithm /
  digits, and everything you need around the primitives.

  Highlights:

  - **TOTP** — configurable period, digits, algorithm, and `t0` epoch offset. Verify with a tunable drift window (±N
    periods) — matches Google Authenticator's internal tolerance by default.
  - **HOTP** — counter-based cousin plus the RFC 4226 §7.4 **resync protocol** (`resynchronize`) for drifted hardware
    tokens.
  - **Provisioning** — `provisioningUri` emits `otpauth://` URIs compatible with Google Authenticator, Microsoft
    Authenticator, Authy, 1Password, Bitwarden, Aegis, Yubico Authenticator, and every other mainstream 2FA app. Refuses
    `SHA-224` / `SHA-384` in URIs (spec doesn't ship them) but accepts them in `hotp` / `totp` for server-server flows.
  - **Enrollment sugar** — `enroll({ label, issuer })` mints the secret, builds the URI, and issues backup codes in one
    call. Round-trippable via `parseProvisioningUri`.
  - **Backup codes** — unambiguous Crockford alphabet by default (no 0/O/1/I/L), plus 5 ready-made presets (`numeric`,
    `long`, `hex`, `short`, `crockford`). `verifyBackupCode(input, list)` walks the stored list in constant time.
  - **Replay defense** — opt-in `replay` option on `verifyTotp` makes each code single-use per counter per key. Works
    with any store shaped like `@exortek/security`'s rate-limit stores (memory / Redis / custom).
  - **Digit range 6-10** — matches Bitwarden / 1Password's widest support; refuses 11+ (would emit biased leading
    digit).
  - **All 5 SHA variants** — SHA-1 default, plus 224 / 256 / 384 / 512 for programmatic flows.

  Runtime footprint: `node:crypto` only. Zero runtime dependencies.

  106 tests passing including RFC 4226 Appendix D (HOTP counters 0-9) and RFC 6238 Appendix B (TOTP × SHA-1 / SHA-256 /
  SHA-512 at five fixed timestamps). Pure JavaScript, TypeScript types from JSDoc.
