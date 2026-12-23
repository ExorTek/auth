# @exortek/jwk

## 2.0.0

First release of the 2.x line. It collects every change since 1.0.5; upgrade notes: https://auth.memet.dev/jwk/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 1.0.5 break existing callers: `generate('oct')` returns `{ secretJwk, privateJwk }` with no `publicJwk`, and `validate` refuses RSA keys under 2048 bits, an even or `< 3` public exponent and multi-prime keys with `oth`. Upgrade notes: https://auth.memet.dev/jwk/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 9e107ff: **Behaviour change.** `generate('oct')` returns `{ secretJwk, privateJwk }` and no longer a `publicJwk`: a symmetric key has no public half, and handing the secret back under that name invited publishing it. `validate` now rejects RSA keys with a modulus under 2048 bits (option `minModulusBits` to change the floor), an even or `< 3` exponent, and multi-prime keys with `oth`, which Node cannot import.
- 1429acb: **Breaking:** `generate` and `exportJWK` refuse a `use` and `key_ops` that disagree (RFC 7517 §4.3) with `KEY_OPS_CONFLICT`, before the key is made or exported. They used to copy both members as given and return a JWK that `validate` and `importJWK` then refused with the same code. Pass `key_ops` that fit `use`: `sign` / `verify` for `sig`; `encrypt`, `decrypt`, `wrapKey`, `unwrapKey`, `deriveKey`, `deriveBits` for `enc`.
- 97e21ac: Bound RSA keys, refuse small-order Ed25519 keys, and publish usable `key_ops`.

  - **Breaking:** `validate` refuses an RSA `e` with a leading zero byte (a second encoding, and so a second thumbprint, of the same key; it also hid `e = 1`), an `e` longer than 32 bits and a modulus above `maxModulusBits` (new option, default 8192).
  - **Breaking:** `validate` refuses an Ed25519 `x` of small order (the identity point and the points of order 2, 4 and 8), under which one fixed signature verifies every message.
  - **Behaviour change:** the public JWK from `generate` and from `toPublic` carries the public counterpart of `key_ops` (`sign` → `verify`, `decrypt` → `encrypt`, `unwrapKey` → `wrapKey`; `deriveKey` / `deriveBits` dropped, the member omitted when empty). It used to copy `["sign"]`, which every consumer that honours `key_ops` refused as a verification key.
  - **Behaviour change:** `generate` looks curves up as own keys (`{ curve: 'constructor' }` is `UNSUPPORTED_CURVE`, was a raw `TypeError`) and requires `publicExponent` to be an odd integer from 3 to 2^32 - 1 (`INVALID_ARGUMENT`).

### Minor Changes

- 92f0698: Export `./package.json` so tooling can read the package manifest, matching `@exortek/jwks`.
- 1429acb: Add `exportJWK` to the `jwk` namespace object, next to `exportPEM`. The documentation called `jwk.exportJWK(key, options)`, which threw `TypeError: jwk.exportJWK is not a function` because only the named export existed.

### Patch Changes

- 698d3b7: Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
- 8143167: `ImportJWKOptions.alg` is marked `@deprecated`. It was never read and has no effect.
- 8e7a8b9: `generate` validates `kid`, `use`, `alg` and `key_ops` before generating a key, as `exportJWK` already did. An invalid `use` or a non-array `key_ops` now throws `INVALID_ARGUMENT` instead of producing a malformed JWK. Both functions share one metadata schema.
- d486aeb: `thumbprint`, `canonicalise` and `validate` look up `kty`, `crv` and the digest with `Object.hasOwn`, so `constructor` / `__proto__` / `toString` now fail with `UNSUPPORTED_KTY`, `UNSUPPORTED_CURVE` or `UNSUPPORTED_ALGORITHM` instead of a `TypeError` or a raw OpenSSL error.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 17e257c: Internal: the JWK curve parameter tables now have one definition site instead of being repeated across packages. No behaviour change.
- c7599f3: The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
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

## 1.0.5

### Patch Changes

- 3b047e7: `toPublic` refuses key types other than RSA / EC / OKP instead of returning an unknown-kty JWK with its private members intact.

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

- Internal refactor: errors extend the shared `BaseError`; base64url delegates to `@exortek/shared/base64url`; argument
  guards bind through `@exortek/shared/asserts` via `internal/guards.js`; `exportJWK` options validated through
  `@exortek/shared/validate`. No public API change.

## 1.0.0

### Major Changes

- f5fbbd6: Initial release of `@exortek/jwk` — JSON Web Key for Node.js 22+. **RFC 7517** (JWK), **RFC 7518 §6**
  (per-kty parameters), **RFC 8037** (Ed25519 / Ed448 / X25519 / X448), **RFC 8812** (`secp256k1`), **RFC 7638**
  (thumbprint), **RFC 9278** (thumbprint URI). Zero dependencies. Pure `node:crypto`.

  Surface:

  - `generate(kty, options)` — EC / RSA / OKP / oct, returns both public and private JWK.
  - `importJWK` / `exportJWK` — round-trips via `node:crypto.KeyObject`.
  - `importPEM(pemOrDer, 'spki' | 'pkcs8' | 'x509')` — X.509 certificate → public key supported.
  - `exportPEM` — sensible default (private→PKCS#8, public→SPKI), ambiguous combinations rejected.
  - `thumbprint(jwk, digest)` — RFC 7638 base64url digest.
  - `thumbprintURI(jwk, digest)` — RFC 9278 `urn:ietf:params:oauth:jwk-thumbprint:sha-256:…`.
  - `matches(a, b)` — thumbprint-based semantic equality across projections.
  - `toPublic(jwk)` — defensive private-member strip (drops `d` + full RSA CRT set + `oth`); throws on `oct`.
  - `validate` / `isValid` — strict RFC 7517 §4 + per-kty checks; enforces §4.3 `use`/`key_ops` consistency;
    `requirePublic` / `requirePrivate` guards.

  5 tree-shakeable subpaths plus root: `./generate`, `./import`, `./export`, `./thumbprint`, `./validate`.

  70 tests including the RFC 7638 §3.1 reference vector, all supported EC + OKP curves, and base64url edge cases.
