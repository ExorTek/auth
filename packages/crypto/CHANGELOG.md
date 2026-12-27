# @exortek/crypto

## 3.0.1

### Patch Changes

- 43e9c80: The type declarations now carry the notes the docs already give: `verifyHmac` returns `false` for an upper-case hex or unpadded base64 string signature (decode it to a Buffer first), pbkdf2 and scrypt cost grows with `keyLength`, the default paseto `requireExp` applies to claims objects only, and a JWT always carries `typ` (use `@exortek/jws` for a JWS without one).

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/crypto/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 49caa94: The digest is now selected by `options.hash` in every function. Before, it was
  `algo` (`hash`, `hmac`, `verifyHmac`, `signValue`, `unsignValue`,
  `fingerprint`), `digest` (`pbkdf2`) or `kdf` (`encryptWithPassphrase`,
  `decryptWithPassphrase`).

  Migration: rename the option to `hash`.

  ```js
  hmac(data, secret, { hash: 'sha512' }); // was { algo: 'sha512' }
  await pbkdf2(password, { salt, hash: 'sha256' }); // was { digest: 'sha256' }
  await encryptWithPassphrase(data, pass, { hash: 'sha256' }); // was { kdf: 'sha256' }
  ```

  The old names still work as deprecated aliases for this major. Passing `hash`
  together with an old name that says something else now throws
  `INVALID_ARGUMENT`. Error messages name `options.hash`. `options.algo` on
  `sign`, `verify` and the ciphers is unchanged.
- 578922d: PBKDF2 and scrypt parameters now come from one table shared with
  `@exortek/password`.

  `pbkdf2(pw, { salt, digest: 'sha384' })` without explicit `iterations` now runs
  600,000 iterations instead of 250,000 and derives a different key. Keys derived
  before used 250,000; pass `iterations: 250_000` to reproduce them. Other
  digests, and `encryptWithPassphrase` / `decryptWithPassphrase`, are unchanged.

  `scrypt`:

  - A non-power-of-two `N` now fails with an error that says so.
  - `maxmem` defaults to `128 * N * r` + 16 MiB instead of Node's 32 MiB, so
    larger `N` values work without it. Set `maxmem` if you need to cap memory.
- d9cdb54: Removed the undocumented `encode.base64.randomBase64`. Use `random.base64` from
  `@exortek/crypto/random`, or `bytes(n).toString('base64')`.
- 49caa94: The package root no longer exports `hex`, `base64`, `base64url`, `crockford`
  or `base58` as flat names. They were the random generators, while
  `@exortek/crypto/encode` uses the same five names for the codecs.

  Migration:

  ```js
  // before
  import { base64url } from '@exortek/crypto';
  base64url(32);

  // after
  import { random } from '@exortek/crypto';
  random.base64url(32);
  // or: import { base64url } from '@exortek/crypto/random';
  ```

  `@exortek/crypto/random` is unchanged. In `@exortek/auth`, `crypto.hex` and
  the other four become `crypto.random.hex`.
- a7cf5cf: `seal()` no longer takes a bare number as `ttl`. It meant seconds here and
  milliseconds in every other duration option, so `{ ttl: 60000 }` silently made
  a 16-hour token.

  Migration:

  - `seal(x, secret, { ttl: 900 })` → `seal(x, secret, { ttlSeconds: 900 })`
    (or `{ ttl: '15m' }`)
  - `ttlMs` is available for millisecond values.
  - Pass exactly one of `ttl`, `ttlSeconds`, `ttlMs`.
  - `ttl` strings now accept the same units as the rest of the stack
    (`'15 minutes'`, `'2 hours'`, `'1y'`). A unit is required, and fractional or
    negative values are refused.

  Tokens already issued still open: the token format did not change.
- 3cb5602: Refuse weak keys and secrets, accept only the canonical spelling of MACs and encodings, and keep every bad-input failure typed.

  - **Breaking:** `encryptAsymmetric`, `decryptAsymmetric`, `encryptHybrid` and `decryptHybrid` require an RSA key of at least 2048 bits, the same floor `sign` / `verify` already enforced. A 512- or 1024-bit RSA key, an `rsa-pss` key, or an EC / Ed25519 / X25519 key throws `INVALID_KEY` (before, small RSA keys encrypted and the others leaked raw OpenSSL errors). A plaintext too long for the key throws `INVALID_ARGUMENT` naming the maximum; any other `publicEncrypt` failure is `INVALID_KEY`.
  - **Breaking:** the polymorphic `encrypt` / `decrypt` throw `INVALID_ARGUMENT` for `options.aad` with a public or private key. RSA-OAEP has no associated data and the option used to be dropped silently.
  - **Breaking:** `signValue` / `unsignValue` require a secret of at least 16 bytes (32 recommended) and throw `INVALID_ARGUMENT` otherwise, so an unset `COOKIE_SECRET` read as `''` no longer signs forgeable values. `allowShortSecret: true` keeps a short, non-empty secret working during a rotation. `hmac` / `verifyHmac` refuse a zero-length key.
  - **Breaking:** `verify` and `verifyHmac` accept a string MAC or signature only in the spelling this library emits: lower-case hex, unpadded base64url, base64 padded to a multiple of 4. Upper-case hex, unpadded or over-padded base64 and padded base64url now return `false`. `decryptWithPassphrase` reads a hex token in lower case only.
  - **Breaking:** `encode.hex.decode`, `encode.base64.decode` and `encode.base64url.decode` are canonical by default and throw `INVALID_ENCODING` for other spellings. Pass `{ loose: true }` to read third-party input as before.
  - **Behaviour change:** `encryptWithPassphrase` refuses an empty passphrase (`INVALID_ARGUMENT`) and checks `hash` against `sha256` / `sha384` / `sha512` before anything else, so `{ kdf: 5 }` or `{ hash: 'constructor' }` give `UNSUPPORTED_ALGORITHM` instead of a raw `TypeError` or a message read from the object prototype.
  - **Behaviour change:** `pbkdf2` caps `keyLength` at 255 × the digest length (8160 bytes for `sha256`) with `INVALID_ARGUMENT`; `2 ** 31` used to surface as a raw `RangeError`.
  - The `seal` / `unseal` key cache holds 64 entries in least-recently-used order instead of 8 in insertion order, so several secrets × contexts no longer miss on every call, and it is keyed by a SHA-256 of the secret, so a string secret is no longer held as a map key. New export `clearSealKeyCache()` drops every derived key, for secret retirement and tests.
  - `aes-256-cbc` derives its encryption and MAC sub-keys once per `KeyObject` instead of on every call.

  `@exortek/session` and `@exortek/opaque` depend on `@exortek/crypto` and need this new major; an application that imports an older `@exortek/crypto` major directly ends up with two copies, and `instanceof CryptoError` checks fail across them.
- c7599f3: Durations outside the Date range are refused.

  **Breaking changes**

  - **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

  **Fixes**

  - The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 52c3a1d: `unsignValue` returns `null` for a missing or non-string value.

  - **Behaviour change:** `unsignValue(signed, secret)` returns `null` when `signed` is not a string, for example `req.cookies.sid` when the cookie is absent, or an array from a repeated query parameter. It used to throw `INVALID_ARGUMENT`, so code that matched on `null` as the documentation says answered every request without the cookie with a 500. A bad `secret` or bad `options` still throw, because they are configuration errors.

### Minor Changes

- 452df30: `aes-256-cbc` is now authenticated (encrypt-then-MAC). The key is split with HKDF-SHA256 into an encryption key and a MAC key, and `encryptSymmetric` returns a 32-byte `tag`, an HMAC-SHA256 over the algorithm id, IV and ciphertext. `decryptSymmetric` verifies it in constant time before the cipher sees any data, so every failure is the same `DECRYPT_FAILED`. `encryptToString` / `decryptFromString` pack `iv || tag || ciphertext` as for the AEAD algorithms.

  Security: the old `aes-256-cbc` had no MAC, so ciphertext was malleable (flipping an IV bit flipped the same plaintext bit) and padding errors formed a padding oracle for anyone who could submit tokens.

  Behaviour change: `aes-256-cbc` ciphertext written by earlier versions no longer decrypts, because the tag is required. Migrate it with `decryptSymmetric(ct, key, { algo: 'aes-256-cbc', iv, unsafeNoAuth: true })` and re-encrypt. `unsafeNoAuth` is refused for AEAD algorithms and is never honoured by `decryptFromString`. The documented `Auth` column for CBC is now a 256-bit tag.
- a17b596: `random.crockford(size)` now aligns with `encode.crockford`: it is `encode.crockford(random.bytes(size))`, so
  `encode.crockford.decode(random.crockford(n))` returns exactly `n` bytes. Previously it used a right-aligned BigInt
  encoding (ULID style) that did not round-trip when `size * 8` is not a multiple of 5. Output length
  (`ceil(size * 8 / 5)`) and alphabet are unchanged; only the bit alignment of the final character differs for such sizes.
  `random.ulid()` is unaffected.
- 452df30: `seal` and `unseal` take `options.context` (1-128 bytes). It is mixed into the key derivation, so a token sealed for one flow fails with `TOKEN_TAMPERED` in any other flow that shares the secret, without every handler having to check a `purpose` field. Tokens sealed without a context are unchanged and only open without one. The GCM tag length is now pinned on decrypt.
- 452df30: `sign` and `verify` now bind `options.algo` to the key. The key's type, named curve and RSA modulus size must match the algorithm, otherwise `INVALID_KEY` is thrown. Before, `algo` only chose a hash, so `eddsa` with an RSA key silently produced an RSA signature, `es256` accepted a P-384 key, `rs256` with an EC key leaked a raw OpenSSL error, and 512-bit RSA was accepted. RSA keys under 2048 bits are now refused. Code that relied on a mismatched pair (non-interoperable signatures) will start to throw.
- 452df30: `verifyHmac` and `verify` (asymmetric) now decode string MACs and signatures strictly. Before, `Buffer.from` silently stopped at the first invalid hex character and ignored whitespace, mixed alphabets and non-canonical trailing bits in base64, so `mac + '!!junk'`, a MAC with embedded newlines, or a base64url MAC passed as base64 all verified — letting anything keyed on the wire string (replay caches, deny lists) be bypassed by respelling the same value. Any value that is not the canonical spelling of its bytes now returns `false`.

### Patch Changes

- c428632: The published types now resolve `KeyObject` to `node:crypto`'s `KeyObject`. Before, every `KeyObject` parameter and return value (`encrypt`, `decrypt`, `thumbprint`, `sign`, the key generators and others) was typed `any`. No runtime change. TypeScript code that passed something other than a `KeyObject` to these parameters now gets a type error.
- 15f3721: `encode.base64url.decode` (and `verify` / `verifyHmac` with `encoding:
  'base64url'`) now refuse a wrong number of `=` padding characters, such as
  `'QUJD=='` or `'QQ='`. Unpadded and correctly padded input still works.
- 15f3721: `decryptWithPassphrase` now refuses a token that is not the exact string
  `encryptWithPassphrase` produced (stray padding, whitespace or other
  characters), with `INVALID_CIPHERTEXT`.
- c475d2c: `seal` / `unseal` now cache the derived key for Buffer and Uint8Array secrets
  too, not only strings, so they no longer re-run HKDF on every call. The cache
  is keyed by a hash of the secret's contents and holds at most 8 keys.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 452df30: Failures that used to escape as raw Node errors now carry a `CryptoError` code. A symmetric key whose size does not match the algorithm (for example a 256-bit key with `aes-128-gcm`) throws `INVALID_KEY` instead of a `RangeError`; an object that merely looks like a `KeyObject` (`{ type: 'secret' }`) is rejected with `INVALID_KEY` because key checks now use `instanceof KeyObject`; and `fingerprint` of input nested more than 64 levels throws `INVALID_ARGUMENT` instead of overflowing the stack.
- 452df30: Option tables ignore inherited `Object.prototype` keys. `token(32, { encoding: 'constructor' })` used to return a Number object with no randomness, and `algo: 'constructor'` escaped as a raw `TypeError`; both now fail with a coded `CryptoError`.
- 941ed73: `encryptWithPassphrase` / `decryptWithPassphrase` now default `iterations` to the floor of the chosen `kdf` (210,000 for `sha512`, 600,000 for `sha256` and `sha384`). Before, the single 210,000 default was below the `sha256` / `sha384` floor, so those digests always threw `INVALID_ARGUMENT` unless `iterations` was passed explicitly. The default `sha512` behaviour is unchanged.
- e12243f: `random.hex` now names itself (`hex size`, not `bytes size`) in its invalid-size error, and `random.code` draws all placeholders of one kind in a single batch.
- 53d477f: `sign` now throws a `CryptoError` with code `INVALID_KEY` when OpenSSL refuses a key that passed the type and size checks, such as an RSA-PSS key restricted to one digest used with another. Before, the raw OpenSSL `Error` escaped, so `err instanceof CryptoError` was false. The original error is on `cause`.
- 33065ab: Fix: `unseal` validates `options.now`. A `NaN`, string or `-Infinity` made `now > expiresAt` false for every token, silently disabling expiry; it now throws `INVALID_ARGUMENT` unless `now` is a finite number of milliseconds (as `clockSkew` already was).
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 5a85f55: `uuid7()` stays strictly ordered when a process loads both the ESM and the CommonJS build of the package, for example an ESM application with a CommonJS dependency that requires it. Each build kept its own counter, so ids from the two interleaved out of order within a millisecond. The counter now lives in one process-wide slot that both builds share.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 2.0.0

### Major Changes

- ef623b3: Cipher and seal hardening.
  
  - `seal` / `unseal` require every secret to be at least 32 bytes (`seal(x, '')` used to work).
  - AEAD decryption (`decryptSymmetric`, `decryptFromString`, `decryptHybrid`) requires the full 16-byte tag and pins `authTagLength`; a truncated GCM tag (4 bytes verified before) is `DECRYPT_FAILED`. IV length is checked too.
  - `unseal` and `decryptFromString` accept only the canonical unpadded base64url token — `t + '='`, whitespace or junk characters no longer decode to the same value.
  - `unseal` rejects a non-finite or negative `clockSkew` (NaN used to disable expiry).
  - `aad` with a non-AEAD algorithm (`aes-256-cbc`) is `INVALID_ARGUMENT` instead of being silently ignored.
  - `encryptWithPassphrase` enforces the OWASP PBKDF2 floor (SHA-512 210,000; SHA-256 / SHA-384 600,000 iterations); decryption still honours the caller's value.
  - `base58.decode` refuses input over 1024 characters unless `maxLength` is raised.
  - `fingerprint` accepts shared (non-cyclic) references.
  
  **Migration**
  
  - Use ≥ 32-byte seal secrets (`crypto.randomBytes(32)`).
  - Mint passphrase tokens with at least the floor iterations.
  - Drop `aad` from CBC calls (or move to an AEAD algorithm).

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

## 1.1.0

### Minor Changes

- b827c5c: `base64url.decode` now rejects non-canonical input.

  Node ignores the unused low bits of a final base64url character, so several distinct strings decoded to identical
  bytes — `'aGVsbG8'`, `'aGVsbG9'`, `'aGVsbG-'` and `'aGVsbG_'` all produced `"hello"`. Anything keyed on the encoded
  form, such as a deny list, a dedupe set or a replay cache, would treat one value as several.

  `decode` now accepts only the canonical spelling of the bytes and raises `INVALID_ENCODING` otherwise. Padding is
  still accepted, and anything produced by `base64url.encode` still round-trips.

  **This is a behaviour change.** Input your callers previously got bytes back for may now throw. If you accept
  base64url from an external source and want the old leniency, re-encode from the decoded bytes before comparing.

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

## 1.0.9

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

## 1.0.8

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 1.0.7

### Patch Changes

- Internal refactor: argument guards bind through `@exortek/shared/asserts` via `internal/guards.js`; timing-safe
  compare, byte helpers, Crockford codec, and rejection-sampling primitives now delegate to the shared package. No
  public API change; all exports behave identically.

## 1.0.6

### Patch Changes

- eaf7921: Build hygiene: `build` and `clean` scripts now remove `dist/` **and** `tsconfig.tsbuildinfo` before every
  build. Without the pre-clean, `tsc --incremental` could skip regenerating type declarations for removed/renamed source
  files, leaving stale `.d.ts` artifacts inside `dist/` — which `files: ["dist"]` would then ship in the tarball.

## 1.0.5

### Patch Changes

- 31a1159: `seal`/`unseal` now cache the HKDF-derived encryption key when the secret is a string, so the derivation runs
  once per string secret instead of on every call. Session verify is the hot path here — this cuts one HMAC-SHA-256 per
  token roundtrip.

  Buffer / Uint8Array secrets are deliberately not cached: their contents can be mutated (zeroised) after the fact, and
  an identity-keyed cache would then serve a key for material that no longer exists. Deployments that need caching
  should pass a string secret.

  The cache holds at most 8 entries; realistic rotation windows use 1-3 concurrent secrets so eviction is a safety
  valve, not a steady-state path.

## 1.0.4

### Patch Changes

- a6a1e6b: - **HKDF `length` bound respects the chosen hash.** The 255 × hashLen limit is now computed against the real
  hash output size (SHA-256 → 8160, SHA-384 → 12240, SHA-512 → 16320) instead of the hard-coded SHA-512 ceiling. Calls
  that would previously slip past validation and surface a raw Node `RangeError` are now rejected with
  `CryptoError(INVALID_ARGUMENT)`, matching the rest of the package's error contract.
  - **`unseal` accepts a secret array for rotation.** Pass `[newest, …older]` as the second argument; each key is tried
    in order and the first that authenticates wins. Enables graceful key rotation without invalidating tokens minted
    under the previous secret. Backwards-compatible — a bare secret still works exactly as before.

## 1.0.3

### Patch Changes

- Ships the `dist/*.mjs` / `dist/*.cjs` bundles unminified for auditability. Consumers can now read the shipped code in
  `node_modules`, stack traces reference real function names (`fingerprint`, `assertEncoding`) instead of mangled
  one-letters, and supply-chain tools (Socket, Snyk) can parse the tarball without heuristics. Follows the convention
  set by jose, jsonwebtoken, zod, drizzle, and every other serious Node auth library. Tarball grows from ~68 kB to ~222
  kB — well within reason for a Node library.

## 1.0.2

### Patch Changes

- Replaces terse error messages across the whole surface with actionable ones that name what the caller passed and point
  at the fix. Example: `cipher.encrypt(data, promise)` now throws
  `key must be a KeyObject; got a Promise — did you forget "await"?`. Every message change is text only — no `ErrorCode`
  renames, no API changes.

## 1.0.1

### Patch Changes

- Slim published tarball — apply Terser to the CJS output (previously only ESM was minified) and drop `.map` sourcemap /
  `.d.ts.map` declaration-map files. No runtime behaviour change. Package tarball drops from ~140 kB to ~68 kB.

## 1.0.0

### Major Changes

- Initial release — hash, HMAC, KDFs, AEAD ciphers, asymmetric signatures, sealed timed tokens, CSPRNG, and encoders,
  all built on node:crypto.
