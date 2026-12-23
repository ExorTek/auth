# @exortek/jws

## 2.0.0

First release of the 2.x line. It collects every change since 1.1.0; upgrade notes: https://auth.memet.dev/jws/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- a02998e: `sign` (and `signDetached` / `signJson` in jws) now lets the top-level `kid`
  (and `typ` in jwt) win over the same member of `options.header`, as
  `@exortek/jwe` already did. Before, `options.header` silently overrode them.

  Migration: only calls that pass both with different values change. Remove the
  top-level option to keep the value from `options.header`.
- 74edc61: Security: close the Buffer form of HS*/RS* algorithm confusion. The guard that refused a PEM *string* as an HMAC secret did not cover the same key as a `Buffer` (`fs.readFileSync('pub.pem')`) or as SPKI / PKCS#1 / PKCS#8 / SEC1 DER bytes, so with an HS* algorithm in the allowlist an attacker who knows the public key could forge tokens. Buffers and `Uint8Array`s that are PEM or parse as a DER key are now refused with `INVALID_KEY` for HS256/384/512. **Behaviour change:** a shared secret that happens to be a valid DER key is refused; use random bytes.
- 97e21ac: Refuse malformed headers and keys earlier, keep every failure typed, and let `verifyJson` work with the JWKS resolvers.

  - **Breaking:** a protected header whose `kid` is not a string is refused with `INVALID_HEADER` before the key resolver runs (it reached the resolver unchanged, so a `{ "$ne": null }` lookup value came from the token). `sign` refuses a non-string `kid` option.
  - **Breaking:** `crit` may not list a parameter RFC 7515 §4.1 defines (`alg`, `kid`, `typ`, …), on sign and on verify, and a listed name must be an own member of the header.
  - **Breaking:** `options.header` must be an object (`INVALID_ARGUMENT`); an own `__proto__` member and a non-string `typ`, `kid` or `cty` are refused (`INVALID_HEADER`).
  - **Breaking:** `maxTokenSize` and `maxSignatures` must be positive integers and `knownCriticalHeaders` an iterable of strings that is not a string (`INVALID_ARGUMENT`). A string limit used to switch the cap off.
  - **Breaking:** RSA keys with a modulus above 8192 bits or a public exponent above 32 bits, and small-order Ed25519 public JWKs, are refused with `INVALID_KEY`.
  - **Behaviour change:** `decode` throws `INVALID_HEADER` for a header that is not an object; `sign` throws `INVALID_KEY` (with `cause`) when node:crypto cannot sign with the key for the alg, and `INVALID_PAYLOAD` for a payload JSON cannot serialise. These were raw `TypeError` / OpenSSL errors.
  - **Behaviour change:** `verifyJson` moves on to the next signature when the resolver throws an error with code `KEY_NOT_FOUND` (what `@exortek/jwks` throws for an unknown `kid`); any other resolver error still aborts.
  - **Behaviour change:** the `verifyJson` size guard counts the payload and each signature's `protected` and `signature` members instead of the whole serialised object.
  - A public JWK is imported once per set of key members, so a resolver that returns a fresh object per call no longer re-imports it; `alg` / `use` / `key_ops` of a JWK are checked on every call. An HMAC `Buffer` secret is imported once per Buffer and no longer probed for a DER key on every call.

### Minor Changes

- 92f0698: Export `./package.json` so tooling can read the package manifest, matching `@exortek/jwks`.
- 7e416bb: Handle RFC 7797 `b64` strictly and consistently. Fail-closed changes: `verify`, `verifyDetached` and `decode` now reject a non-boolean `b64` and a `b64: false` header whose `crit` does not list `b64` (`INVALID_HEADER`); `verifyJson` rejects `b64: false` with `CRIT_UNSUPPORTED` instead of verifying it as if the payload were base64url. `sign`, `signDetached` and `signJson` now throw `INVALID_HEADER` when `options.header` contains `alg`, `crit` or `b64` (use the dedicated options; `alg` was previously ignored silently).
- d486aeb: A verify key array may now hold `{ kid, key }` entries, and a lone key without its own `kid` is used even when the token carries one. Before, an array of `KeyObject`s could never match a token with a `kid`, since a `KeyObject` has no metadata to match on.

### Patch Changes

- 698d3b7: Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
- 7b9a9d4: Move the compact-token split and payload decode helpers into `internal/`. The `@exortek/jws/decode` and `@exortek/jwe/decode` bundles no longer export the undocumented `_splitCompact` and `_decodePayload` names. They were not part of the documented API.
- 0c489bc: Share one token-size guard across the token packages. `@exortek/jwe` now measures a compact token in UTF-8 bytes, as its siblings and its own JSON path already did, instead of UTF-16 characters; the `TOKEN_TOO_LARGE` message says "bytes" accordingly. The default limits (8192 bytes compact, 65536 bytes JSON) are unchanged.
- 74edc61: Fix: `sign` with `b64: false` now rejects compact payloads outside the RFC 7797 §5.2 alphabet (`%x20-2D / %x2F-7E`) with `INVALID_PAYLOAD`. Previously a non-UTF-8 payload was decoded lossily into the compact segment while the signature covered the raw bytes, producing a token no verifier could check. Use `signDetached` for other payloads.
- d217193: Internal: compact and JSON signing share one protected-header builder and payload coercion, and compact and JSON verify share one allowlist and header-shape guard. Error codes and messages are unchanged.
- 0bd103b: `signJson` now throws `INVALID_ARGUMENT` when a signer asks for `b64: false`. RFC 7797 unencoded payloads are compact-only here, and `verifyJson` already refuses them, but `signJson` used to ignore the flag and emit an ordinary base64url JWS.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- d486aeb: ES256 no longer accepts a P-384 or secp256k1 `KeyObject` / PEM key (and ES384, ES512, ES256K likewise): the curve is checked the way the JWK path already did, so a key on the wrong curve can no longer sign a token no verifier accepts, or let ES256 and ES256K cross over. An `EdDSA` token whose `kid` selects an X25519 JWK now fails with `INVALID_KEY` / `INVALID_SIGNATURE` instead of a raw OpenSSL error that mapped to a 500. A JWK mutated in place (a hot-reloaded secret) is re-imported instead of trusted stale.
- c7599f3: The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
- 1429acb: README corrections, no code change:

  - jws: resolver samples throw `KEY_NOT_FOUND` on a miss (a resolver that returns `undefined` fails with `INVALID_KEY`), `{ kid, key }` key-array entries are shown, and ECDSA's raw R‖S format cites RFC 7518 §3.4.
  - jwe: the durations note no longer sits inside the quick-start code fence, the error list includes `INVALID_ARGUMENT`, and the Node.js floor reads 22.10.
  - paseto: the token-pair samples reuse one access key for `create` and `rotate`, the `complete: true` footer sample says the footer is a string, the error list includes `INVALID_KEY_PURPOSE`, and the API is described as synchronous (only `tokenPair` returns promises).
  - jwt: the module table lists `verifyAccess` and the store factories, and the resolver-error sample imports and builds what it uses.
  - jwks: every `staleWhileError` sample sets `maxStale`, and the `cache` option is documented.
  - jwk: the quick start states the `generate('oct')` result shape; the post-quantum section no longer predicts Node.js versions.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- b497978: The type declarations now pull in the Node.js types they use. They name the global `Buffer` (and `node:crypto` types) but did not reference `@types/node`, and TypeScript 6 no longer includes installed `@types/*` packages by default: a project with `@types/node` installed but not listed in `compilerOptions.types` got a `Cannot find name 'Buffer'` error at each use, or, with `skipLibCheck`, `any` in place of `Buffer` in every signature that returns bytes. Each declaration file that uses a Node.js type now starts with `/// <reference types="node" />`.

  `@types/node` is declared as an optional peer dependency (`>=22.7.4 <27`: 22.7.4 is the first release whose `Buffer` type is generic, which the declarations use, and 26 the newest Node major the packages support). The declarations also need TypeScript 5.7 or later.

## 1.1.0

### Minor Changes

- 3b047e7: - `verifyJson` enforces `maxTokenSize` (default 64 KiB for the serialized JSON) and `maxSignatures` (default 8) before decoding or verifying.
  - A JWK that declares `alg`, `use` or `key_ops` is only used for that alg / signatures / that operation.
  - JWK keys are imported once per object; HMAC signs with the KeyObject directly and ECDSA uses IEEE P1363 natively.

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

## 1.0.2

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 1.0.1

### Patch Changes

- Internal refactor: errors extend the shared `BaseError`; `base64url`, `algorithms`, `crit`, `ecdsa`, `resolver`, and
  `keys.js` delegate to `@exortek/shared`; argument guards bind through `@exortek/shared/asserts` via
  `internal/guards.js`. No public API change.

## 1.0.0

### Major Changes

- c78fe22: Initial release of `@exortek/jws` — JSON Web Signature for Node.js 22+. **RFC 7515** (JWS core), **RFC 7518
  §3** (JWA algorithms), **RFC 7797** (unencoded payload), **RFC 8037** (Ed25519 / Ed448), **RFC 8812** (`secp256k1`),
  **RFC 8725** (best current practices). Zero dependencies. Server-only. Pure `node:crypto`.

  Surface:

  - **Compact serialisation.** `sign(payload, key, { alg })` and `verify(token, keyish, { alg: [...] })`. Payload can be
    JSON, string, or `Buffer`. Key input is polymorphic — `KeyObject`, `Buffer` (HMAC), JWK object, JWK array with `kid`
    dispatch, or `async (header) => key`.
  - **Detached content** (RFC 7515 §F) — `signDetached` / `verifyDetached` with an empty payload segment and out-of-band
    bytes.
  - **Unencoded payload** (RFC 7797) — `sign(..., { b64: false })` with auto `crit: ['b64']` injection and `.` guard.
  - **Detached + `b64: false` together** — the canonical form for `x-jws-signature` (Open Banking) and JAdES. Signing
    input is `encHeader.rawBytes`; the emitted token still carries an empty payload segment.
  - **JSON serialisation** (RFC 7515 §7.2) — `signJson` / `verifyJson` covering both the flattened (single signer) and
    general (multi-signer) forms.
  - **UNSAFE inspection** — `decode` and `decodeProtectedHeader` for `kid` extraction before choosing a resolver.

  Algorithm matrix: **HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, ES256K, EdDSA** (Ed25519 + Ed448
  driven by key type). ECDSA signatures round-trip through the RFC 7515 §3.4 raw R‖S form.

  Five modern guarantees `jose` does not enforce out of the box:

  1. **Mandatory `alg` allowlist on verify** — omission raises `MISSING_ALG_ALLOWLIST`.
  2. **`alg: 'none'` refused everywhere** — no flag, no config; dedicated `ALGORITHM_NONE_FORBIDDEN` code.
  3. **`crit` strict by default** — unknown critical headers raise `CRIT_UNSUPPORTED`; extend via
     `knownCriticalHeaders`.
  4. **Async key resolver as a first-class input** — plain function, no `createLocalJWKSet` factory dance.
  5. **Granular `ErrorCode` enum** — 13 machine-branchable codes.

  Key-material minimums enforced at the sign / verify boundary:

  - **HMAC (RFC 7518 §3.2)** — HS256 ≥ 32 B, HS384 ≥ 48 B, HS512 ≥ 64 B.
  - **RSA (RFC 7518 §3.3 / §3.5)** — RS / PS keys with a modulus under 2048 bits are refused with `INVALID_KEY`, whether
    supplied as a `KeyObject` or a JWK.

  Tree-shakeable subpaths: `./sign`, `./verify`, `./decode`, `./json`, plus the root namespace.

  **103 tests** covering the algorithm matrix, RFC 7515 Appendix A test vectors (§A.1–§A.4), detached / `b64: false` /
  JSON round-trips (including the detached + `b64: false` combination), the resolver polymorphism surface, and a
  CVE-labelled security suite (CVE-2015-9235 algorithm confusion, CVE-2015-2951 `alg: 'none'`, silent-allowlist
  regressions, `crit` misuse, header tamper, HMAC key length, RSA-1024 refusal, DoS via `maxTokenSize`).

  **Documented 1.0 non-goals** (see the per-module web docs):

  - `b64: false` in JSON serialisation is not supported (compact + detached forms cover it).
  - `verifyJson` `kid` dispatch reads only the protected header; place `kid` there or use an async resolver.
