# @exortek/jwe

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/jwe/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 2.0.0 break existing callers: `expiresIn` values from 1 to 999 throw, JWKs whose `use`, `alg` or `key_ops` do not fit are refused, RSA-OAEP keys under 2048 bits are refused on decrypt, and every `DECRYPTION_FAILED` message changed. Upgrade notes: https://auth.memet.dev/jwe/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**
  
  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 6d8c3bb: Harden JWE key and header handling. Behaviour changes (fail-closed):
  
  - RSA-OAEP decrypt enforces the same 2048-bit modulus minimum as encrypt.
  - JWK keys are checked before use: `use` must be `enc`, `alg` must match the JWE `alg`, and `key_ops` must permit the operation (`INVALID_KEY`).
  - Bare `ECDH-ES` rejects a non-empty Encrypted Key segment, like `dir`.
  - `crit` rejects empty arrays, duplicates and spec-defined names (`enc`, `alg`, ...) on both encrypt and decrypt, and `encrypt`/`encryptJson` now require every listed name to be present in the header.
  - `decryptJson` throws `INVALID_TOKEN` for a non-object recipient instead of a raw `TypeError`.
  - Every `DECRYPTION_FAILED` now carries the same message (`decryption failed`); the specific reason moved to `cause`.
  - `alg` / `enc` lookups use own-property checks, so `constructor`, `toString` and `__proto__` give `UNSUPPORTED_ALGORITHM` / `UNSUPPORTED_ENCRYPTION`.
- 74edc61: Security: refuse ambiguous bare-number durations. A bare number is milliseconds in `@exortek/jwe` and `@exortek/paseto` but seconds in `@exortek/jwt`, so `expiresIn: 900` minted a 0.9 s token. In jwe (`expiresIn`) and paseto (`expiresIn`, `notBefore`, `clockTolerance`) a bare number from 1 to 999, or a unit-less numeric string, now throws `INVALID_ARGUMENT`; `0`, values from 1000 up and anything with a unit (`'1h'`, `'30s'`) behave as before. **Behaviour change:** pass a unit. The READMEs of all three packages document the difference. `@exortek/jwt`: `reuseWindow` is documented as seconds in the typings (it always was).

### Minor Changes

- a02998e: `decrypt` and `decryptJson` results now also carry `header` and `kid`, matching the
  `{ header, payload, kid }` shape of `jws` / `jwt` `verify`. `protectedHeader` stays.
- 92f0698: Export `./package.json` so tooling can read the package manifest, matching `@exortek/jwks`.
- 4ff4d2d: Security: `decrypt()` and `decryptJson()` no longer skip expiry checks on malformed input.
  
  - `clockTolerance` accepts the same values as `@exortek/jwt` (seconds, or a duration string such as `'30s'`) and throws `INVALID_ARGUMENT` for anything else. Previously a string made the comparison `NaN`, so expired tokens were accepted.
  - An `exp` claim that is present but not a finite number is rejected with the new `INVALID_PAYLOAD` error code instead of being ignored.
- 7d68ab3: `decrypt` and `decryptJson` accept the same polymorphic key input as jws and jwt: an array of JWKs (matched on the token's `kid`), an array of `{ kid, key }` entries, or a `(header) => key` function, sync or async. The key is selected only after the `alg` / `enc` allowlists pass; a key that cannot be selected raises `KEY_NOT_FOUND`. A single key behaves exactly as before.

### Patch Changes

- 698d3b7: Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
- b26cc2c: Fix the `resolver` usage example in the `@exortek/jwks` remote resolver docs, which showed a `jws.verify` call shape that does not exist, and list the JSON serialization in the `@exortek/jwe` package description.
- 7b9a9d4: Move the compact-token split and payload decode helpers into `internal/`. The `@exortek/jws/decode` and `@exortek/jwe/decode` bundles no longer export the undocumented `_splitCompact` and `_decodePayload` names. They were not part of the documented API.
- c1d51cd: The HMAC secret length check and the RSA 2048-bit floor now come from one shared implementation. Error codes and messages are unchanged.
- 0c489bc: Share one token-size guard across the token packages. `@exortek/jwe` now measures a compact token in UTF-8 bytes, as its siblings and its own JSON path already did, instead of UTF-16 characters; the `TOKEN_TOO_LARGE` message says "bytes" accordingly. The default limits (8192 bytes compact, 65536 bytes JSON) are unchanged.
- 967b4a4: Comments only: removed notes that described features as still to come when they have shipped.
- c14ef33: `decryptJson` rethrows an unexpected non-`JweError` raised while processing a recipient instead of masking it as `KEY_NOT_FOUND`. The fallback `KEY_NOT_FOUND` carries the last recipient error as `cause`.
- f93876e: `decryptJson` now rethrows a key resolver's own failure (any error that is not a `JweError`, such as a key-store outage) instead of swallowing it and reporting `KEY_NOT_FOUND`. A resolver that reports a missing key still lets the next recipient be tried. This matches `decrypt`.
- 2a5693e: Internal: the compact and JSON decrypt paths share one allowlist guard, and `apu`, `apv` and `aad` go through the shared byte coercion. A wrong-typed `aad`, `apu` or `apv` still raises `INVALID_ARGUMENT`; the message now names the option.
- d7d1e02: `crit` validation now runs through the same shared checks as jws and jwt instead of a local copy. Behaviour is unchanged for valid input; an empty-string name in `crit` is now refused with `INVALID_HEADER`.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 17e257c: Internal: the JWK curve parameter tables now have one definition site instead of being repeated across packages. No behaviour change.

## 2.0.0

### Major Changes

- 3b047e7: - `decryptJson` requires the protected, shared-unprotected and per-recipient headers to be disjoint (RFC 7516 §7.2.1) and `crit` to be protected; it returns `protectedHeader` (authenticated members only), `unprotectedHeader` and the joint `header` separately. Previously an unprotected recipient header could override a protected value and was reported as protected.
  - `encryptJson` refuses a parameter set both in `options.header` and on a recipient.
  - `decryptJson` enforces `maxTokenSize` (default 64 KiB) and `maxRecipients` (default 8).
  - A `zip` header is rejected instead of returning still-compressed bytes.
  
  **Migration:** read `kid` and other per-recipient members from `header` or `unprotectedHeader`, not `protectedHeader`.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.

## 1.0.2

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.0.1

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

## 1.0.0

### Major Changes

- 3465d01: Initial release of `@exortek/jwe` — JSON Web Encryption (RFC 7516 / RFC 7518 §4–§5) for Node.js 22+.

  - Compact and JSON (General + Flattened, multi-recipient) serializations.
  - Key management: `RSA-OAEP`, `RSA-OAEP-256`, `ECDH-ES` (direct + `A128KW` / `A256KW` wrap), `A128KW`, `A256KW`,
    `dir`. ECDH-ES supports EC (P-256/P-384/P-521) and X25519, deriving keys via the RFC 7518 §4.6.2 Concat KDF.
  - Content encryption: `A128GCM`, `A192GCM`, `A256GCM`, `A128CBC-HS256`, `A256CBC-HS512`.
  - Mandatory `alg` + `enc` allowlists on `decrypt`; `RSA1_5` is never accepted. Unsafe `decode` /
    `decodeProtectedHeader` for header inspection. Zero runtime dependencies, built on `node:crypto`.
