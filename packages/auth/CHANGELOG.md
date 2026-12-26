# @exortek/auth

## 4.0.0

First release of the 4.x line. Upgrade notes: https://auth.memet.dev/auth/upgrading

### Major Changes

- 05239a1: **Breaking:** `@exortek/auth` re-exports `@exortek/oauth2` and `@exortek/oidc`, and both have breaking changes in this release, so the umbrella does too. See the `@exortek/oauth2` 4.0.0 notes (`createOAuth` validates `security.clockTolerance` up front, `authorize({ params })` refuses `response_mode`) and the `@exortek/oidc` 4.0.0 notes (`createClient` refuses a bad `clockTolerance` at construction). The umbrella now requires `@exortek/oauth2` 4.x and `@exortek/oidc` 4.x: an application that also imports either 3.x line directly ends up with two copies, and `instanceof` checks fail across them.

### Minor Changes

- dc02f88: Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.

### Patch Changes

- Updated dependencies [4512a76]
- Updated dependencies [dc02f88]
- Updated dependencies [9373a2f]
- Updated dependencies [92a8550]
- Updated dependencies [e794d92]
- Updated dependencies [414b29a]
- Updated dependencies [7eccb62]
- Updated dependencies [7256529]
- Updated dependencies [8a6d474]
- Updated dependencies [d0d3942]
- Updated dependencies [a7db78e]
- Updated dependencies [27ff432]
- Updated dependencies [cef24b3]
- Updated dependencies [92a8550]
- Updated dependencies [c1f13d7]
- Updated dependencies [e794d92]
- Updated dependencies [804eab5]
- Updated dependencies [7eccb62]
- Updated dependencies [6e560ca]
- Updated dependencies [05239a1]
- Updated dependencies [2fda7af]
- Updated dependencies [73ae91b]
- Updated dependencies [d342e13]
- Updated dependencies [2c0956e]
  - @exortek/apikey@2.1.0
  - @exortek/challenge@3.1.0
  - @exortek/jwt@3.1.0
  - @exortek/magic-link@4.1.0
  - @exortek/oauth2@4.0.0
  - @exortek/oidc@4.0.0
  - @exortek/opaque@3.1.0
  - @exortek/paseto@3.1.0
  - @exortek/session@3.1.0
  - @exortek/jwe@3.1.0
  - @exortek/jwks@2.1.0
  - @exortek/security@3.1.0
  - @exortek/password@3.1.0
  - @exortek/ua@2.0.1

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/auth/upgrading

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
- a02998e: A missing key now reports `KEY_NOT_FOUND`, the code `@exortek/jws`, `jwt` and
  `jwe` already use, instead of `KID_NOT_FOUND`.

  Migration: code that compares against `ErrorCode.KID_NOT_FOUND` keeps working
  (it is now a deprecated alias). Code that compares against the string
  `'KID_NOT_FOUND'` must use `'KEY_NOT_FOUND'`.
- a02998e: Error codes now use the names `@exortek/jwt` uses.

  | Before | After |
  | --- | --- |
  | `SIGNATURE_INVALID` | `INVALID_SIGNATURE` |
  | `NOT_YET_VALID` | `TOKEN_NOT_YET_VALID` |
  | `CLAIM_MISMATCH` (issuer) | `INVALID_ISSUER` |
  | `CLAIM_MISMATCH` (subject) | `INVALID_SUBJECT` |
  | `CLAIM_MISMATCH` (audience) | `INVALID_AUDIENCE` |

  Migration: `ErrorCode.SIGNATURE_INVALID` and `ErrorCode.NOT_YET_VALID` keep
  working as deprecated aliases, but comparisons against the old strings must use
  the new ones. Branches on `CLAIM_MISMATCH` for `iss` / `sub` / `aud` must move
  to the three new codes. `CLAIM_MISMATCH` is still raised for a missing `exp` or
  `iat`, a `maxAge` failure, and claims required from a non-object payload.
- a02998e: `sign` (and `signDetached` / `signJson` in jws) now lets the top-level `kid`
  (and `typ` in jwt) win over the same member of `options.header`, as
  `@exortek/jwe` already did. Before, `options.header` silently overrode them.

  Migration: only calls that pass both with different values change. Remove the
  top-level option to keep the value from `options.header`.
- 0a09e6e: **Breaking:** in `mode: 'api'` the Express login adapter now answers a failed start or callback with JSON `{ error, error_description }` and the error's status, as the Fastify adapter does, instead of calling `next(err)`. Web mode is unchanged.

  To keep the previous behaviour, pass `onError: ({ req, error }) => req.next(error)`.
- ddaea18: **Breaking:** `@exortek/oidc/provider/fastify` no longer exports `adapt`; it was an internal helper of the plugin.

  Register `oidcProviderPlugin` (with `basePath` if needed) instead of adapting handlers yourself. For a single custom route, call the handler directly: `const out = await provider.userinfoHandler()({ method: request.method, url: request.url, headers: request.headers, query: request.query, body: request.body })`, then `reply.status(out.status).headers(out.headers).send(out.body)`.
- d9cdb54: Internal helpers are no longer exported from public subpaths. They were never
  documented as API.

  - `@exortek/otp/hotp` no longer exports `_hotpFromKey` or `_verifyHotpForward`.
    The subpath exports `hotp`, `verifyHotp` and `resynchronize`.
  - `@exortek/password/bcrypt` no longer exports `preparePasswordForBcrypt`.
- 03a66ab: `@exortek/auth` re-exports `@exortek/oauth2` and `@exortek/security`, and both have breaking changes in this release, so the umbrella does too. See the `@exortek/oauth2` 3.0.0 notes (allowlisted resource indicators, enforced consent) and the `@exortek/security` 3.0.0 notes (header defaults, HTTPS-only redirects, `SecurityError` for every bad argument).
- 5a85f55: Peer dependencies have bounded ranges.

  **Breaking changes**

  - **Breaking:** every peer dependency now has one range with an upper bound, limited to the majors the package is tested on: `express` `^4.21.0 || ^5.0.0`, `fastify` `^4.28.0 || ^5.0.0`, `@fastify/cookie` `^9.0.0 || ^10.0.0 || ^11.0.0`, `ioredis` `^5.0.0 || ^6.0.0`, `redis` `^4.6.0 || ^5.0.0 || ^6.0.0`, `argon2` `>=0.44.0 <1`, `bcryptjs` `^3.0.3`. The ranges were open-ended (`>=4`, `>=4.0.0`, `>=5.0.0`, `>=9.0.0`, `>=0.44.0`), so any future major installed without a warning. A peer below the new lower bound or on a newer major now gives a peer warning, or `ERESOLVE` with npm.
  - **Breaking:** the Fastify plugins of `@exortek/security`, `@exortek/session`, `@exortek/ua`, `@exortek/apikey`, `@exortek/oauth2` and `@exortek/oidc` declare the Fastify range `^4.28.0 || ^5.0.0` in their plugin metadata instead of `>=4`, so Fastify refuses to register them on another major.

  **Fixes**

  - `@exortek/auth` declares every optional peer of the packages it forwards (`argon2`, `bcryptjs`, `ioredis`, `redis`, `@fastify/cookie`, `@types/node`, besides `express` and `fastify`). Under Yarn Plug'n'Play with the fallback off, `@exortek/password` reached through the umbrella reported an installed `argon2` as missing.
  - The store documentation names the supported client majors and Redis 6.2 or later as the server floor.

### Minor Changes

- 0cd2aaf: The UA middleware accepts `attach` for the request property, as the other adapters do; `property` still works. The
  Express bot guard is also exported as `./middleware/bot-guard/express` (`./middleware/bot-guard` stays), and both
  Fastify plugins declare `fastify: '>=4'`.
- b497978: Forward every leaf subpath, default exports included.

  - New subpaths `@exortek/auth/apikey/express`, `@exortek/auth/apikey/fastify` and `@exortek/auth/session/stores`, which the leaf packages publish but the umbrella did not forward (`ERR_PACKAGE_PATH_NOT_EXPORTED`).
  - `security/fastify`, `security/express`, `session/fastify`, `session/express`, `ua/middleware/fastify` and `ua/middleware/bot-guard/fastify` now forward the leaf's default export. `export *` never re-exports `default`, so `import plugin from '@exortek/auth/session/fastify'` failed at link time while the same line on `@exortek/session/fastify` worked.
- c7599f3: `@exortek/ua` exports its Express and Fastify adapters as `@exortek/ua/express` and `@exortek/ua/fastify`, next to the existing `./middleware/express` and `./middleware/fastify` paths, as `@exortek/apikey` does. The umbrella forwards them as `@exortek/auth/ua/express` and `@exortek/auth/ua/fastify`.

  The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.

### Patch Changes

- a9280c8: Docs: the README quick start runs. It called `password.hash`, `jwt.tokenPair.create`, `otp.totp.generate`, `security.rateLimit(...)` and `ua.isBot`, none of which exist on the namespaces (each namespace is the leaf package's root module), and imported a `fastify` export that no subpath has. It now uses `password.scrypt.hash`, `tokenPair` from `@exortek/auth/jwt/token-pair` with the options it requires, `otp.totp(secret)`, `security.rateLimit.fixed(...)` with a store, `isBot` from `@exortek/auth/ua/bots`, and `securityPlugin` from `@exortek/auth/security/fastify`.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- b497978: Type the `require` side of every subpath for CommonJS TypeScript projects. One ESM-flavoured `.d.ts` was served to both `import` and `require`; since the packages are `"type": "module"`, TypeScript read it as an ES module, so a CommonJS project compiled with `module: node16` or `node18` (or `nodenext` before TypeScript 5.8) got TS1471 / TS1479 on every import, although `require()` works at runtime. Each entry now ships a `.d.cts` next to its `.d.ts`, and every `exports` entry nests its types under the condition they belong to: `import: { types: …d.ts, default: …mjs }`, `require: { types: …d.cts, default: …cjs }`. The files that load at runtime are unchanged; the top-level `types` field stays for older tooling.
- Updated dependencies
  - @exortek/apikey@2.0.0
  - @exortek/challenge@3.0.0
  - @exortek/crypto@3.0.0
  - @exortek/jwe@3.0.0
  - @exortek/jwk@2.0.0
  - @exortek/jwks@2.0.0
  - @exortek/jws@2.0.0
  - @exortek/jwt@3.0.0
  - @exortek/magic-link@4.0.0
  - @exortek/oauth2@3.0.0
  - @exortek/oidc@3.0.0
  - @exortek/opaque@3.0.0
  - @exortek/otp@2.0.0
  - @exortek/paseto@3.0.0
  - @exortek/passkey@3.0.0
  - @exortek/password@3.0.0
  - @exortek/security@3.0.0
  - @exortek/session@3.0.0
  - @exortek/ua@2.0.0

## 2.0.0

### Major Changes

- c83515f: - Re-exports the new majors of `challenge`, `crypto`, `jwe`, `jwt`, `magic-link`, `oauth2`, `oidc`, `opaque`, `paseto`, `passkey`, `password`, `security` and `session`. These majors carry security fixes from a repo-wide audit, and several make an unsafe default an error.
  - The umbrella's own surface is unchanged: it still re-exports every package as a namespace and from each subpath.
  
  **Migration:** follow the **Migration** notes in each re-exported package's CHANGELOG for this release. The changes most likely to affect existing code:
  - PASETO keys are now typed (`keys.local(...)` / `keys.secret(...)` / `keys.public(...)`).
  - crypto, session and trusted-device secrets must be at least 32 bytes.
  - `session` impersonation requires an authorize hook.
  - opaque tokens are random-only and `create()` requires `expiresIn`.
  - `challenge` single-use tokens must be consumed.
  - `magic-link` normalizes email addresses.
  - `passkey` binds each credential to its user.
  - `security`'s `getClientIp` follows Express trust-proxy semantics.
  - The oauth2 server restricts dynamic client registration and scopes.

### Patch Changes

- Updated dependencies [d370002]
- Updated dependencies [d370002]
- Updated dependencies [ef623b3]
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [3b047e7]
- Updated dependencies [d370002]
- Updated dependencies [9953042]
- Updated dependencies [3b047e7]
- Updated dependencies [b54218e]
- Updated dependencies [b54218e]
- Updated dependencies [d370002]
- Updated dependencies [d370002]
- Updated dependencies [3b047e7]
- Updated dependencies [d370002]
- Updated dependencies [9953042]
- Updated dependencies [d370002]
- Updated dependencies [9953042]
- Updated dependencies [9953042]
- Updated dependencies [7264d17]
- Updated dependencies [ef623b3]
- Updated dependencies [9953042]
  - @exortek/apikey@1.2.0
  - @exortek/challenge@2.0.0
  - @exortek/crypto@2.0.0
  - @exortek/jwe@2.0.0
  - @exortek/jwks@1.1.2
  - @exortek/jwt@2.0.0
  - @exortek/magic-link@3.0.0
  - @exortek/oauth2@2.0.0
  - @exortek/oidc@2.0.0
  - @exortek/opaque@2.0.0
  - @exortek/paseto@2.0.0
  - @exortek/security@2.0.0
  - @exortek/session@2.0.0
  - @exortek/jwk@1.0.5
  - @exortek/jws@1.1.0
  - @exortek/otp@1.1.5
  - @exortek/passkey@2.0.0
  - @exortek/password@2.0.0
  - @exortek/ua@1.0.4

## 1.0.0

### Major Changes

- 2029de0: Initial release of `@exortek/auth` — the umbrella package.
  
  `@exortek/auth` re-exports every `@exortek/*` primitive from a single install:
  JWT, JWE, JWS, JWK, JWKS, PASETO, password hashing, OTP, passkeys, magic links,
  opaque tokens, sessions, API keys, OAuth 2.1, OpenID Connect, the defensive HTTP
  layer, and UA/bot detection.
  
  - **Namespace imports** — `import { jwt, password, oauth2 } from '@exortek/auth'`
    exposes each leaf package as a namespace object.
  - **Subpath forwarding** — every subpath a leaf package publishes is forwarded
    under a matching path, e.g. `@exortek/auth/jwt/token-pair`,
    `@exortek/auth/oauth2/providers/google`, `@exortek/auth/security/fastify`.
  - **Pure re-export** — every export is a thin `export * from '@exortek/<pkg>'`
    shim referencing the same module objects the leaf packages expose. No
    aggregating API, no renamed bindings, nothing inlined; bundlers tree-shake
    each subpath independently. Types are emitted for every namespace and subpath.
  
  `express` and `fastify` are optional peers, needed only when importing a
  framework adapter subpath.
