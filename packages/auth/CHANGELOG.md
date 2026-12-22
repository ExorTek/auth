# @exortek/auth

## 3.0.0

### Major Changes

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

### Minor Changes

- 0cd2aaf: The UA middleware accepts `attach` for the request property, as the other adapters do; `property` still works. The
  Express bot guard is also exported as `./middleware/bot-guard/express` (`./middleware/bot-guard` stays), and both
  Fastify plugins declare `fastify: '>=4'`.

### Patch Changes

- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- Updated dependencies [15f3721]
- Updated dependencies [49caa94]
- Updated dependencies [578922d]
- Updated dependencies [15f3721]
- Updated dependencies [d9cdb54]
- Updated dependencies [49caa94]
- Updated dependencies [c475d2c]
- Updated dependencies [a7cf5cf]
- Updated dependencies [6f03bc7]
- Updated dependencies [a02998e]
- Updated dependencies [a02998e]
- Updated dependencies [a02998e]
- Updated dependencies [a02998e]
- Updated dependencies [9d56ecb]
- Updated dependencies [9d56ecb]
- Updated dependencies [0a09e6e]
- Updated dependencies [a298010]
- Updated dependencies [bda8a84]
- Updated dependencies [0a09e6e]
- Updated dependencies [0a09e6e]
- Updated dependencies [0d384b5]
- Updated dependencies [124a0b3]
- Updated dependencies [757a131]
- Updated dependencies [757a131]
- Updated dependencies [5cb8a24]
- Updated dependencies [c205fb1]
- Updated dependencies [ddaea18]
- Updated dependencies [aad8d70]
- Updated dependencies [2e349b4]
- Updated dependencies [d9cdb54]
- Updated dependencies [881c73f]
- Updated dependencies [66d9629]
- Updated dependencies [66d9629]
- Updated dependencies [2667dd8]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [66d9629]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [75868a9]
- Updated dependencies [2667dd8]
- Updated dependencies [75868a9]
- Updated dependencies [10d2857]
- Updated dependencies [5d72043]
- Updated dependencies [6afae92]
- Updated dependencies [c320c57]
- Updated dependencies [c320c57]
- Updated dependencies [132fcef]
- Updated dependencies [8f6915a]
- Updated dependencies [1373585]
- Updated dependencies [d21e164]
- Updated dependencies [6f73c2f]
- Updated dependencies [d21e164]
- Updated dependencies [a7cf5cf]
- Updated dependencies [7233671]
- Updated dependencies [9d56ecb]
- Updated dependencies [1831523]
- Updated dependencies [22969f5]
- Updated dependencies [22969f5]
- Updated dependencies [0cd2aaf]
- Updated dependencies [e1f1154]
- Updated dependencies [387f393]
- Updated dependencies [0cd2aaf]
  - @exortek/crypto@3.0.0
  - @exortek/oauth2@3.0.0
  - @exortek/oidc@3.0.0
  - @exortek/otp@2.0.0
  - @exortek/passkey@2.1.0
  - @exortek/security@3.0.0
  - @exortek/ua@1.1.0
  - @exortek/jwe@2.1.0
  - @exortek/jwks@2.0.0
  - @exortek/paseto@3.0.0
  - @exortek/jws@2.0.0
  - @exortek/jwt@3.0.0
  - @exortek/magic-link@3.1.0
  - @exortek/password@3.0.0
  - @exortek/opaque@2.1.0
  - @exortek/session@2.1.0
  - @exortek/apikey@1.3.0
  - @exortek/challenge@2.1.0
- Updated dependencies [2d65912]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [e51dc36]
- Updated dependencies [f04ac7e]
- Updated dependencies [2e630f1]
- Updated dependencies [97d9bd4]
- Updated dependencies [f04ac7e]
- Updated dependencies [1f6fbbb]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [941ed73]
- Updated dependencies [a17b596]
- Updated dependencies [e12243f]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [53d477f]
- Updated dependencies [452df30]
- Updated dependencies [33065ab]
- Updated dependencies [698d3b7]
- Updated dependencies [b26cc2c]
- Updated dependencies [7b9a9d4]
- Updated dependencies [8143167]
- Updated dependencies [92f0698]
- Updated dependencies [c1d51cd]
- Updated dependencies [0c489bc]
- Updated dependencies [967b4a4]
- Updated dependencies [c14ef33]
- Updated dependencies [4ff4d2d]
- Updated dependencies [6d8c3bb]
- Updated dependencies [f93876e]
- Updated dependencies [7d68ab3]
- Updated dependencies [74edc61]
- Updated dependencies [2a5693e]
- Updated dependencies [d7d1e02]
- Updated dependencies [8e7a8b9]
- Updated dependencies [9e107ff]
- Updated dependencies [d486aeb]
- Updated dependencies [74edc61]
- Updated dependencies [9e107ff]
- Updated dependencies [4ff4d2d]
- Updated dependencies [9e107ff]
- Updated dependencies [c14ef33]
- Updated dependencies [8e7a8b9]
- Updated dependencies [7e416bb]
- Updated dependencies [74edc61]
- Updated dependencies [d217193]
- Updated dependencies [74edc61]
- Updated dependencies [0bd103b]
- Updated dependencies [fc890f0]
- Updated dependencies [595f607]
- Updated dependencies [4ff4d2d]
- Updated dependencies [1b40b26]
- Updated dependencies [6016d60]
- Updated dependencies [ccbf6a9]
- Updated dependencies [35cf990]
- Updated dependencies [3bd8662]
- Updated dependencies [452df30]
- Updated dependencies [f04ac7e]
- Updated dependencies [452df30]
- Updated dependencies [2d65912]
- Updated dependencies [f04ac7e]
- Updated dependencies [6065968]
- Updated dependencies [6e6177f]
- Updated dependencies [2e630f1]
- Updated dependencies [93c1544]
- Updated dependencies [2fadbbf]
- Updated dependencies [be36ca8]
- Updated dependencies [984e14f]
- Updated dependencies [91114b4]
- Updated dependencies [d477d23]
- Updated dependencies [9e1216d]
- Updated dependencies [1938f66]
- Updated dependencies [d486aeb]
- Updated dependencies [8b06e8c]
- Updated dependencies [5c9c185]
- Updated dependencies [1b4c418]
- Updated dependencies [979b7f9]
- Updated dependencies [6d7689e]
- Updated dependencies [7e2cfd9]
- Updated dependencies [9095d1b]
- Updated dependencies [74edc61]
- Updated dependencies [898680c]
- Updated dependencies [36b8f22]
- Updated dependencies [1b4c418]
- Updated dependencies [f04ac7e]
- Updated dependencies [a3cac73]
- Updated dependencies [15fa25b]
- Updated dependencies [a3cac73]
- Updated dependencies [2e630f1]
- Updated dependencies [979b7f9]
- Updated dependencies [373cb75]
- Updated dependencies [81a9290]
- Updated dependencies [984e14f]
- Updated dependencies [2fd87a4]
- Updated dependencies [98a76e3]
- Updated dependencies [979b7f9]
- Updated dependencies [36b8f22]
- Updated dependencies [6885779]
- Updated dependencies [6d7689e]
- Updated dependencies [ca168d3]
- Updated dependencies [1938f66]
- Updated dependencies [d6b5e24]
- Updated dependencies [36b8f22]
- Updated dependencies [9095d1b]
- Updated dependencies [653ebe9]
- Updated dependencies [ca168d3]
- Updated dependencies [1b4c418]
- Updated dependencies [3d0a6d0]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [d364506]
- Updated dependencies [2933a0d]
- Updated dependencies [93d9053]
- Updated dependencies [92f0698]
- Updated dependencies [4ff4d2d]
- Updated dependencies [ccbf6a9]
- Updated dependencies [35cf990]
- Updated dependencies [a693c14]
- Updated dependencies [7250662]
- Updated dependencies [5c9c185]
- Updated dependencies [aa41163]
- Updated dependencies [a8073a7]
- Updated dependencies [4cebcd9]
- Updated dependencies [bd08232]
- Updated dependencies [9aa4f3b]
- Updated dependencies [ff0ae32]
- Updated dependencies [31e3dcb]
- Updated dependencies [93e1dc1]
- Updated dependencies [8624f09]
- Updated dependencies [f023bda]
- Updated dependencies [4eedbcd]
- Updated dependencies [7250662]
- Updated dependencies [1f6fbbb]
- Updated dependencies [0a2f6e7]
- Updated dependencies [7250662]
- Updated dependencies [51cc799]
- Updated dependencies [33065ab]
- Updated dependencies [7250662]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [5095d43]
- Updated dependencies [5095d43]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [7849626]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [325bb39]
- Updated dependencies [452df30]
- Updated dependencies [452df30]
- Updated dependencies [c3e1b00]
- Updated dependencies [e12243f]
- Updated dependencies [452df30]
- Updated dependencies [96602d5]
- Updated dependencies [80350ab]
- Updated dependencies [3bd8662]
- Updated dependencies [12fabd8]
- Updated dependencies [a3469ae]
- Updated dependencies [1e6e77c]
- Updated dependencies [02df338]
- Updated dependencies [a560822]
- Updated dependencies [32f044f]
- Updated dependencies [7e31bba]
- Updated dependencies [12fabd8]
- Updated dependencies [1e6e77c]
- Updated dependencies [02df338]
- Updated dependencies [3bd8662]
- Updated dependencies [1b4c418]
- Updated dependencies [401babb]
- Updated dependencies [02df338]
- Updated dependencies [3bd8662]
- Updated dependencies [b1b5549]
- Updated dependencies [b1b5549]
- Updated dependencies [b1b5549]
- Updated dependencies [1b4c418]
- Updated dependencies [452df30]
- Updated dependencies [7e31bba]
- Updated dependencies [3895eee]
- Updated dependencies [99f9e40]
- Updated dependencies [e47da1e]
- Updated dependencies [a560822]
- Updated dependencies [6358439]
- Updated dependencies [ca3e7e9]
- Updated dependencies [3bd8662]
- Updated dependencies [1938f66]
- Updated dependencies [fc8c84c]
- Updated dependencies [edc196e]
- Updated dependencies [02df338]
- Updated dependencies [2d65912]
- Updated dependencies [1b4c418]
- Updated dependencies [6358439]
- Updated dependencies [1f6fbbb]
- Updated dependencies [17e257c]
- Updated dependencies [0a2f6e7]
- Updated dependencies [3bd8662]
- Updated dependencies [33065ab]
- Updated dependencies [d486aeb]
- Updated dependencies [d486aeb]
- Updated dependencies [3c663f7]
- Updated dependencies [eb14065]
- Updated dependencies [452df30]
- Updated dependencies [6358439]
- Updated dependencies [d49a698]
  - @exortek/apikey@1.3.0
  - @exortek/challenge@2.1.0
  - @exortek/passkey@2.1.0
  - @exortek/crypto@3.0.0
  - @exortek/jws@2.0.0
  - @exortek/jwe@2.1.0
  - @exortek/jwt@3.0.0
  - @exortek/jwk@1.1.0
  - @exortek/paseto@3.0.0
  - @exortek/jwks@2.0.0
  - @exortek/oauth2@3.0.0
  - @exortek/oidc@3.0.0
  - @exortek/password@3.0.0
  - @exortek/magic-link@3.1.0
  - @exortek/opaque@2.1.0
  - @exortek/otp@2.0.0
  - @exortek/security@3.0.0
  - @exortek/session@2.1.0
  - @exortek/ua@1.1.0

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
