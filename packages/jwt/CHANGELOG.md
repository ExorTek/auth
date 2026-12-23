# @exortek/jwt

## 3.0.0

First release of the 3.x line. It collects every change since 2.0.0; upgrade notes: https://auth.memet.dev/jwt/upgrading

### Major Changes

- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**
  
  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- ac162c7: **Breaking for some deployments: refresh-token rotation is now one atomic store step, `revoke` of an already-rotated token revokes its family, and rotation on Redis Cluster is refused.**
  
  Token-pair fixes:
  
  - **A failed rotation no longer signs the user out.** Rotation used to mark the presented refresh token used, then mint and store its successor. A failure in between (a signer error, a Redis timeout, a full memory store) spent the token without a successor, and the client's retry was treated as reuse, which revoked the whole family. The new pair is now minted first, and the built-in stores then mark the old token used and store the successor in one atomic step: a Lua script on Redis (one `GET` and one `EVAL` per rotation, down from six round trips), a synchronous update in memory. A failure leaves the old token usable. Custom stores can implement the new optional `rotate(key, nowSec, child, guard)` method. Without it they keep the `markUsed` / mutex path, which now puts the old token back to unused when no successor was stored.
  - **"Log out everywhere" now also stops a rotation in flight.** `revokeAll(familyId)` and `revoke(token)` used to delete records without marking the family revoked, so a rotation that had read its token could store a successor after the delete. `revokeAll` now writes the family tombstone before deleting, as reuse detection does.
  - **Breaking: `revoke(token)` on a token that was already rotated now revokes the whole family.** It used to delete only the spent record and leave the successor valid. Revoking an unused token still deletes only that token.
  - **`revoke` and `revokeAll` take `expiresIn`**, the lifetime of the family tombstone. Pass your `refresh.expiresIn`; the default is 30 days.
  - **A reused `familyId` no longer locks users out.** After reuse detection, every later login that passed the same `familyId` to `create()` failed its first rotation with `REFRESH_REUSED` until the tombstone expired. Refresh records now carry the start time of their lineage, and a tombstone refuses only lineages that started before it. Records written by an earlier version have no start time and stay refused by any tombstone.
  - **`deleteAll({ familyId })` on Redis no longer scans the keyspace when the family has no index.** That happened for every repeated or unknown `revokeAll` and cost one round trip per hundred keys under the prefix. Records written by 2.0.0 or earlier are not in the index; they stay refused by the family tombstone and expire on their own. Set the new Redis store option `scanLegacyFamilies: true` to delete them by scanning instead.
  - A non-package error thrown by a custom store during `create`, `rotate`, `revoke` or `revokeAll` now reaches the caller as `STORE_ERROR` with the original error as `cause`.
  - **Breaking on Redis Cluster:** the rotation script touches keys in several hash slots, and Redis Cluster refuses it with `CROSSSLOT`. Use a single Redis instance (or a primary with replicas) for the token registry.
- a02998e: `sign` (and `signDetached` / `signJson` in jws) now lets the top-level `kid`
  (and `typ` in jwt) win over the same member of `options.header`, as
  `@exortek/jwe` already did. Before, `options.header` silently overrode them.
  
  Migration: only calls that pass both with different values change. Remove the
  top-level option to keep the value from `options.header`.
- 74edc61: Security: close the Buffer form of HS*/RS* algorithm confusion. The guard that refused a PEM *string* as an HMAC secret did not cover the same key as a `Buffer` (`fs.readFileSync('pub.pem')`) or as SPKI / PKCS#1 / PKCS#8 / SEC1 DER bytes, so with an HS* algorithm in the allowlist an attacker who knows the public key could forge tokens. Buffers and `Uint8Array`s that are PEM or parse as a DER key are now refused with `INVALID_KEY` for HS256/384/512. **Behaviour change:** a shared secret that happens to be a valid DER key is refused; use random bytes.
- fc890f0: Security: `verify` closes five claim-validation gaps that needed a validly signed token. `exp`, `nbf` and `iat` must be finite numbers (`{"exp":1e400}` parsed to `Infinity` and never expired). An `iat` in the future no longer satisfies `maxAge`; it is refused with `INVALID_PAYLOAD` unless it is within `clockTolerance`. A negative `clockTolerance` throws `INVALID_ARGUMENT`. `requiredClaims` ignores inherited names such as `toString`. A non-string `iss` is refused with `INVALID_ISSUER` instead of being coerced by a RegExp matcher, and `g` / `y` RegExp matchers no longer alternate between accept and reject. New opt-in `requireExp: true` refuses tokens with no `exp` claim. **Behaviour change:** tokens that relied on any of the rejected shapes now fail verification.
- 74edc61: Security: refuse ambiguous bare-number durations. A bare number is milliseconds in `@exortek/jwe` and `@exortek/paseto` but seconds in `@exortek/jwt`, so `expiresIn: 900` minted a 0.9 s token. In jwe (`expiresIn`) and paseto (`expiresIn`, `notBefore`, `clockTolerance`) a bare number from 1 to 999, or a unit-less numeric string, now throws `INVALID_ARGUMENT`; `0`, values from 1000 up and anything with a unit (`'1h'`, `'30s'`) behave as before. **Behaviour change:** pass a unit. The READMEs of all three packages document the difference. `@exortek/jwt`: `reuseWindow` is documented as seconds in the typings (it always was).

### Minor Changes

- c96051d: The memory store never forgets a live revocation to make room. A full blacklist now rejects new entries with `STORE_ERROR` instead of silently dropping old ones.
  
  With `gc: { strategy: 'lru' }`, only refresh records that were never rotated are evicted at `maxSize`. Blacklist entries, family tombstones and used refresh records stay until they expire. If only those remain, `add` throws `STORE_ERROR`. Raise `maxSize` or use the Redis store if you hit this.
  
  A `maxSize` that is not a positive integer is now rejected when the store is created.
- 92f0698: Export `./package.json` so tooling can read the package manifest, matching `@exortek/jwks`.
- 595f607: `decode`, `decodeProtectedHeader`, `verify` and `peek` now report a header segment that isn't base64url JSON as `INVALID_HEADER` and a payload segment that isn't as `INVALID_PAYLOAD`, with the decode failure as `cause`. Before, both were `INVALID_TOKEN`. `INVALID_TOKEN` stays for a wrong segment count and a bad signature segment. If you branch on `err.code` for malformed tokens, handle the two new codes too.
  
  `sign` now checks `crit` before signing: it must be a non-empty array of unique names, must not list `crit`, and every name must be a header member. A bad `crit` throws `INVALID_HEADER` instead of producing a token that no verifier would accept.
- 4ff4d2d: Security: refresh-family revocation is now sticky, and access tokens always expire.
  
  - `tokenPair.rotate()` writes a `fam-revoked:<familyId>` tombstone before revoking a family on reuse, and checks it before and after minting the child token. Previously a concurrent replay revoked the family but the rotation that was still in flight added its new refresh token afterwards, so a token in a "revoked" family kept rotating. Memory stores count the tombstone in `size()`; do not run the registry on an `lru`/`maxSize` store that can evict it.
  - `tokenPair.create()` and `rotate()` now throw `INVALID_ARGUMENT` when `access.expiresIn` is missing. Previously the access token was signed without `exp` (never expiring) while `accessExpiresAt` reported the current time. There is no opt-out. `accessExpiresAt` now comes from the signed token's `exp`.
- ccbf6a9: `@exortek/jwt/stores` now exports `createMemoryStore` and `createRedisStore` directly, matching `@exortek/paseto/stores`. The `RedisConfig` type also lists the `dialect` option (`'ioredis' | 'node-redis'`) that the Redis store already accepted.
- 35cf990: Harden `tokenPair`. `rotate` and `revoke` reject a non-string or empty refresh token with `INVALID_ARGUMENT` instead of leaking a `node:crypto` `TypeError`. `reuseWindow` above 60 seconds is refused, and `refresh.tokenSize` must be an integer of at least 16 bytes; both used to be accepted without limit. A replay inside the grace window now returns the same successor refresh token (recorded on the parent record, sealed under a key derived from the spent token) with a fresh access token, instead of minting a parallel refresh lineage that never tripped reuse detection. The "access and refresh must not share a key" guard now compares key material across every shape (string, Buffer, `KeyObject`, JWK in any member order), not just identical shapes. New `tokenPair.verifyAccess()` verifies an access token and refuses a signed refresh token (`typ: 'refresh+jwt'`).
  
  Behaviour change: callers that passed `reuseWindow` over 60 seconds or `tokenSize` under 16 now get `INVALID_ARGUMENT`, and a grace-window replay no longer returns a different refresh token than the first rotation.
- 96602d5: Revoking a refresh-token family (`deleteAll({ familyId })`, used by reuse detection and logout-everywhere) no longer scans every record. The memory store keeps a family index, and the Redis store keeps a `<prefix>~fam~<familyId>` set with a TTL; before, one replay walked the whole store (a full keyspace `SCAN` + `MGET` on Redis), which any logged-in user could trigger repeatedly. Families written before this release have no Redis index, so their first revoke still falls back to one scan. Behaviour change: the memory store's default `maxSize` is now `1_000_000` and a full store rejects new records with `STORE_ERROR` instead of growing without bound (expired records are swept first). `gc.strategy: 'lru'` keeps its evict-oldest behaviour and stays unbounded unless you set `maxSize`.
- d486aeb: A verify key array may now hold `{ kid, key }` entries, and a lone key without its own `kid` is used even when the token carries one. Before, an array of `KeyObject`s could never match a token with a `kid`, since a `KeyObject` has no metadata to match on.

### Patch Changes

- c96051d: The Redis store now rejects a client that lacks `get`, `set`, `del`, `exists`, `scan` or `eval` with `STORE_ERROR` when it is created, instead of failing on first use. The `dialect` option now also applies to the refresh-family index, which used the auto-detected dialect before.
- c96051d: Refresh-token reuse detection now revokes the family even when the store cannot take the family tombstone, for example because it is full. Before, the failed write stopped the revocation and the family stayed usable.
- 10d2857: Type declarations only: references to types that did not exist now point at real ones, so they no longer resolve to `any`.
  No runtime change.
- 698d3b7: Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
- 7b9a9d4: Move the compact-token split and payload decode helpers into `internal/`. The `@exortek/jws/decode` and `@exortek/jwe/decode` bundles no longer export the undocumented `_splitCompact` and `_decodePayload` names. They were not part of the documented API.
- c1d51cd: The HMAC secret length check and the RSA 2048-bit floor now come from one shared implementation. Error codes and messages are unchanged.
- 0c489bc: Share one token-size guard across the token packages. `@exortek/jwe` now measures a compact token in UTF-8 bytes, as its siblings and its own JSON path already did, instead of UTF-16 characters; the `TOKEN_TOO_LARGE` message says "bytes" accordingly. The default limits (8192 bytes compact, 65536 bytes JSON) are unchanged.
- 967b4a4: Comments only: removed notes that described features as still to come when they have shipped.
- 1b40b26: README: revoke by `jti` or family id, never by the token string or its hash, because ECDSA signatures are malleable.
- 6016d60: Import `randomUUID` statically instead of through a dynamic import when generating UUID `jti` values. No behaviour change.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- d486aeb: ES256 no longer accepts a P-384 or secp256k1 `KeyObject` / PEM key (and ES384, ES512, ES256K likewise): the curve is checked the way the JWK path already did, so a key on the wrong curve can no longer sign a token no verifier accepts, or let ES256 and ES256K cross over. An `EdDSA` token whose `kid` selects an X25519 JWK now fails with `INVALID_KEY` / `INVALID_SIGNATURE` instead of a raw OpenSSL error that mapped to a 500. A JWK mutated in place (a hot-reloaded secret) is re-imported instead of trusted stale.
- 3c663f7: Refresh-token rotation, reuse detection and the grace-window replay now run on one shared implementation instead of two copies. Behaviour, error codes and stored records are unchanged.

## 2.0.0

### Major Changes

- 3b047e7: - `tokenPair` with `refresh.opaque: false` signs refresh tokens with `typ: refresh+jwt` and refuses a `secret.refresh` equal to `secret.access` (a refresh token under the access key verified as an access token).
  - HMAC algorithms reject a PEM key or certificate with `INVALID_KEY` instead of an untyped TypeError.
  - A JWK that declares `alg`, `use` or `key_ops` is only used for that alg / signatures / that operation.
  - JWK objects and PEM / secret strings are imported once and reused (ES256 verify with a PEM: 48.5 → 34.3 µs); HMAC signs with the KeyObject directly and ECDSA uses IEEE P1363 natively.
  
  **Migration:** give `tokenPair` distinct access and refresh keys when `refresh.opaque` is `false`; treat key objects as immutable once used.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - Redis refresh-token stores no longer rewrite the stored record when a token is rotated. The atomic `markUsed` script used to decode and re-encode the record with Redis's cjson, which turned empty arrays in the stored claims into `{}` and rounded large numbers. A record created without metadata also crashed the script.
  - The "used" stamp is now stored as a top-level `usedAt` field in the record. A record stamped by an earlier version is still treated as used. During a rolling upgrade, an instance still on the old version reads a token that a new instance has rotated as unused. Finish the upgrade before relying on reuse detection across instances.
  - `revokeAll` (`deleteAll`) escapes glob characters in the key prefix and fetches and deletes each SCAN page in one round trip each.

## 1.3.0

### Minor Changes

- 89aea87: Validate custom store implementations at construction time. `createStore('custom', { impl })` previously
  accepted any object and returned it verbatim, so a store missing a required method surfaced only later as a
  `TypeError` deep inside a token operation. It now asserts the impl exposes the core registry contract — `add`, `has`,
  `get`, `delete`, `deleteAll` — and throws `INVALID_ARGUMENT` immediately when one is missing (`markUsed` stays
  optional, since only refresh-token rotation calls it).

  Behaviour change: an incomplete custom store that happened to work — because the missing method was never exercised —
  is now rejected up front. Complete implementations are unaffected and are still returned verbatim (no wrapping).

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.2.3

### Patch Changes

- 925efa8: Fix the Redis store's client detection so the blacklist and refresh registry work with both supported
  clients.

  `createStore('redis', …)` identified an `ioredis` client by its constructor name, which never matches a real instance
  — so every ioredis client took the node-redis code path and `add()` sent the wrong `SET` argument form. Separately,
  `markUsed()` ignored the detected dialect entirely and always used the ioredis `eval` form, which node-redis accepts
  but executes with no keys. Detection now probes the client's API surface, `markUsed()` branches like the rest of the
  store, and `deleteAll()` seeds its `SCAN` cursor as a string (node-redis requires this from v6, which the declared
  peer range admits).

  If you previously worked around this by passing `dialect` explicitly, that option still works and still takes
  precedence.

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- 0a94f13: Smaller bundles — the internal argument-guard helpers are now tree-shakeable.

  Each package bundles the guard helpers it uses. They were previously built as one object holding all fourteen, which a
  bundler cannot take apart, so every package shipped all of them regardless of how many it called. They are now
  individually importable, and each package pulls in only what it uses.

  No API change: the errors, codes and messages raised by argument validation are identical. Published bundles shrink by
  roughly 7-18% depending on the package.

## 1.2.2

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

## 1.2.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 1.2.0

### Minor Changes

- 48f1b5e: Add atomic `markUsed()` to memory and redis stores (Lua CAS on Redis). `tokenPair.rotate()` now uses it for
  cross-process safe reuse detection. Custom stores without `markUsed` fall back to the existing in-process mutex.

### Patch Changes

- d28fbfb: Add `options.dialect` (`'ioredis' | 'node-redis'`) to `createRedisStore` so wrapped/proxied Redis clients can
  bypass constructor-name auto-detection.

## 1.1.0

### Minor Changes

- `tokenPair`: `refresh.alg` is now optional on the default opaque path (`opaque: true`, the default), where it was
  previously required but decorative — random bytes never touch it. Still required when `refresh.opaque: false` (signed
  JWT refresh). Additive change; existing configs continue to work.

## 1.0.0

### Major Changes

- e984b9a: Initial release of `@exortek/jwt` — JSON Web Token for Node.js 22+. **RFC 7519** (JWT core), **RFC 8725**
  (best current practice), **RFC 9068** (OAuth 2.0 access-token profile), **RFC 6749 §10.4** (refresh-token
  reuse-detection threat model), **RFC 7518** (JWA algorithms), **RFC 8037** (Ed25519 / Ed448), **RFC 8812**
  (`secp256k1`). Zero dependencies. Server-only.

  ## Surface
  - **Core (root export):** `sign`, `verify`, `peek`, `decode`, `decodeProtectedHeader`, `JwtError`, `ErrorCode`, `jwt`
    namespace.
  - **`@exortek/jwt/token-pair`:** `tokenPair.create / .rotate / .revoke / .revokeAll` with RFC 6749 §10.4 reuse
    detection.
  - **`@exortek/jwt/stores`:** `createStore('memory' | 'redis' | 'custom', ...)` with `interval` / `lazy` / `lru` GC
    strategies for the in-process store, native TTL for Redis (both ioredis and redis@4 clients auto-detected), and a
    `custom` factory that accepts the caller's own `Store` implementation.

  ## Algorithm matrix

  HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, ES256K, EdDSA (Ed25519 + Ed448). **`none` refused
  everywhere** — no flag can enable it. RSA modulus ≥ 2048 (RFC 7518 §3.3 / §3.5) and HMAC minimum secret bytes (RFC
  7518 §3.2) enforced across every input branch.

  ## Twelve differentiators
  1. **`tokenPair` with reuse detection** — the killer feature; no other JWT lib ships this.
  2. **Mandatory `alg` allowlist on verify** — `MISSING_ALG_ALLOWLIST` before any parsing.
  3. **`alg: 'none'` refused everywhere** — dedicated `ALGORITHM_NONE_FORBIDDEN` code.
  4. **Blacklist store** — memory + Redis + custom with three GC strategies.
  5. **Custom-fn escape hatch on every knob** — `hashFn`, `generate`, `issuer` / `audience` async predicates, encoding
     matrix, `jwtId` factory.
  6. **`typ` enforcement + RFC 9068 (`at+jwt`) preset.**
  7. **`maxAge` — iat freshness policy** for leaked-token mitigation.
  8. **`scope` validation first-class** (`requiredScopes`), reading `payload.scope` (RFC 8693 §4.2) or `payload.scp`
     (array).
  9. **`peek`** — signature-verified inspection without claim checks (audit / logging safe path).
  10. **`sign` metadata return** — `{ token, jti, expiresAt, issuedAt, alg, kid }`.
  11. **`aud` array + `iss` array on verify** — multi-tenant SaaS native; RFC 7519 §4.1.3 array-form audience handled.
  12. **PEM string + X.509 certificate input** — `fs.readFileSync('./private.pem', 'utf8')` shape works directly.

  ## Key input polymorphism

  `KeyObject` | `Buffer` / `Uint8Array` (HMAC) | **PEM string** (private / public / X.509 cert — dispatched on the
  `-----BEGIN` header) | **HMAC secret string** (UTF-8 bytes, matching `jsonwebtoken`) | JWK object | JWK array (kid
  dispatch) | `async (header) => key` resolver.

  ## Deliberate omissions
  - Callback-style API (Promise-only)
  - Synchronous `sign` / `verify`
  - `ignoreExpiration` / `ignoreNotBefore` (`peek` is the safe alternative)
  - `mutatePayload` (payload always immutable)
  - `allowInsecureKeySizes` / `allowInvalidAsymmetricKeyTypes` (footguns)
  - `zip: 'DEF'` compression
  - `x5u` URL fetch (SSRF surface)
  - SHA-1 based algorithms

  ## Tests

  **96 tests** covering the algorithm matrix, PEM / X.509 / string / Buffer / JWK / JWK-array / async-resolver key
  inputs, the full claim surface (`exp`, `nbf`, `iat`, `maxAge`, `iss` / `aud` / `sub` / `nonce` matchers,
  `requiredClaims`, `requiredScopes`, `typ`, `currentDate`), tokenPair (create / rotate / reuse-detection / grace-window
  / detectReuse-off / revoke / revokeAll), stores (memory GC strategies + custom impl + redis dialect detection), and a
  CVE-labelled security suite (CVE-2015-9235 algorithm confusion, CVE-2015-2951 `alg: 'none'`, silent-allowlist
  regressions, tamper detection, shape guards, key material minimums, DoS via `maxTokenSize`).
