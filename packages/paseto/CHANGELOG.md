# @exortek/paseto

## 3.1.0

### Minor Changes

- c96051d: The memory store never forgets a live revocation to make room. A full blacklist now rejects new entries with `STORE_ERROR` instead of silently dropping old ones.
  
  With `gc: { strategy: 'lru' }`, only refresh records that were never rotated are evicted at `maxSize`. Blacklist entries, family tombstones and used refresh records stay until they expire. If only those remain, `add` throws `STORE_ERROR`. Raise `maxSize` or use the Redis store if you hit this.
  
  A `maxSize` that is not a positive integer is now rejected when the store is created.

### Patch Changes

- a2ebc66: Type declarations are more precise. The published `.d.ts` files now import `KeyObject` from `node:crypto`, so `keys.secret` and `keys.public` are typed instead of referring to an unresolved name. No runtime change.
- c96051d: The Redis store now rejects a client that lacks `get`, `set`, `del`, `exists`, `scan` or `eval` with `STORE_ERROR` when it is created, instead of failing on first use. The `dialect` option now also applies to the refresh-family index, which used the auto-detected dialect before.
- c96051d: Refresh-token reuse detection now revokes the family even when the store cannot take the family tombstone, for example because it is full. Before, the failed write stopped the revocation and the family stayed usable.

## 3.0.0

### Major Changes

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

### Minor Changes

- 92f0698: Export `./package.json` so tooling can read the package manifest, matching `@exortek/jwks`.
- 74edc61: Security: refuse ambiguous bare-number durations. A bare number is milliseconds in `@exortek/jwe` and `@exortek/paseto` but seconds in `@exortek/jwt`, so `expiresIn: 900` minted a 0.9 s token. In jwe (`expiresIn`) and paseto (`expiresIn`, `notBefore`, `clockTolerance`) a bare number from 1 to 999, or a unit-less numeric string, now throws `INVALID_ARGUMENT`; `0`, values from 1000 up and anything with a unit (`'1h'`, `'30s'`) behave as before. **Behaviour change:** pass a unit. The READMEs of all three packages document the difference. `@exortek/jwt`: `reuseWindow` is documented as seconds in the typings (it always was).
- 93d9053: Claim options are now authoritative: `expiresIn`, `notBefore`, `issuer`, `subject`, `audience`, `jti` and `iat` override the same claim on the payload, so caller-controlled input can no longer choose its own `exp` / `iss` / `aud` / `sub`. Behaviour change: code that relied on a payload claim beating the option now gets the option's value. `exp` / `nbf` / `iat` are parsed as strict RFC 3339 (`"Jan 1 2099"`, `"2099"` and zone-less strings are rejected with `INVALID_TOKEN`). New opt-in verify options `requireExp` and `maxAge` (requires `iat`, rejects old and future-dated tokens). BLAKE2b and HChaCha20 scratch state and derived keys are zeroed after use, and known-answer tests cover both primitives.
- 35cf990: Harden `tokenPair`, mirroring `@exortek/jwt`. `rotate` and `revoke` reject a non-string or empty refresh token with `INVALID_ARGUMENT`. `reuseWindow` above 60 seconds is refused and `refresh.tokenSize` must be an integer of at least 16 bytes. A replay inside the grace window returns the same sealed successor refresh token with a fresh access token instead of minting a parallel refresh lineage.
  
  Behaviour change: callers that passed `reuseWindow` over 60 seconds or `tokenSize` under 16 now get `INVALID_ARGUMENT`, and a grace-window replay no longer returns a different refresh token than the first rotation.
- 96602d5: Revoking a refresh-token family (`deleteAll({ familyId })`, used by reuse detection and logout-everywhere) no longer scans every record. The memory store keeps a family index, and the Redis store keeps a `<prefix>~fam~<familyId>` set with a TTL; before, one replay walked the whole store (a full keyspace `SCAN` + `MGET` on Redis), which any logged-in user could trigger repeatedly. Families written before this release have no Redis index, so their first revoke still falls back to one scan. Behaviour change: the memory store's default `maxSize` is now `1_000_000` and a full store rejects new records with `STORE_ERROR` instead of growing without bound (expired records are swept first). `gc.strategy: 'lru'` keeps its evict-oldest behaviour and stays unbounded unless you set `maxSize`.

### Patch Changes

- 881c73f: `decode` now refuses a token with an empty footer segment (`v4.local.<body>.`)
  with `INVALID_TOKEN`, as `decrypt` and `verify` already did.
- 698d3b7: Build each package's typed base64url codec from one shared binding. Decode failures in `@exortek/jws`, `@exortek/jwe` and `@exortek/jwt` now carry the original error as `cause`. `@exortek/paseto` now throws `PasetoError` with `INVALID_ARGUMENT` when it is asked to base64url-encode something that is not bytes, instead of a bare `TypeError`.
- 0c489bc: Share one token-size guard across the token packages. `@exortek/jwe` now measures a compact token in UTF-8 bytes, as its siblings and its own JSON path already did, instead of UTF-16 characters; the `TOKEN_TOO_LARGE` message says "bytes" accordingly. The default limits (8192 bytes compact, 65536 bytes JSON) are unchanged.
- 967b4a4: Comments only: removed notes that described features as still to come when they have shipped.
- 2933a0d: `encrypt` and `sign` now pass a `Buffer` or `Uint8Array` payload or footer through untouched. Before, byte input was mistaken for an object and JSON-encoded, so the token carried `{"type":"Buffer","data":[…]}` (or an object of indexed bytes plus claims) instead of the bytes you gave.
- 92f0698: Declare `ioredis` and `redis` as optional peer dependencies. The Redis store already accepts either client; this only documents it, as `@exortek/jwt` does.
- 4ff4d2d: Security: refresh-family revocation is now sticky. `tokenPair.rotate()` writes a `fam-revoked:<familyId>` tombstone before revoking a family on reuse, and checks it before and after minting the child token, so a rotation that was already in flight can no longer leave a live refresh token in a revoked family. Memory stores count the tombstone in `size()`; do not run the registry on an `lru`/`maxSize` store that can evict it.
- ccbf6a9: `createStore` now carries per-kind `@overload` types (memory / redis / custom), so the options argument is checked against the chosen kind. Types only; no runtime change.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 3c663f7: Refresh-token rotation, reuse detection and the grace-window replay now run on one shared implementation instead of two copies. Behaviour, error codes and stored records are unchanged.

## 2.0.0

### Major Changes

- 3b047e7: Typed keys and token hardening.
  
  - **Typed keys (algorithm lucidity).** `generateKey()` / `generateKeyPair()` return `PasetoKey` objects carrying version + purpose; `keys.local` / `keys.secret` / `keys.public` wrap existing material. `encrypt` / `decrypt` only take `local` keys, `sign` only `secret`, `verify` only `public` — anything else, including a bare buffer, throws the new `INVALID_KEY_PURPOSE`. Previously a v4.public public key worked as a v4.local key, so anyone holding it could mint local tokens.
  - `tokenPair` passed seconds where `encrypt` / `sign` expect milliseconds: `access.expiresIn: 900` produced a token valid for 0.9 s. Token `exp` now matches the reported expiry.
  - `tokenPair` with `refresh.opaque: false` refuses a refresh key equal to the access key.
  - A token with an empty footer segment (trailing `.`) is rejected.
  - `issuer` / `subject` / `audience` requirements reject a payload that is not a claims object.
  - BLAKE2b is ~15× faster (32-bit lanes instead of BigInt).
  
  **Migration**
  
  - Replace raw key buffers with `keys.local(bytes)`, `keys.secret(bytes)` and `keys.public(bytes)`; persist keys with `key.export()`.
  - Give `tokenPair` distinct `secret.access` and `secret.refresh` keys when `refresh.opaque` is `false`.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - Redis refresh-token stores no longer rewrite the stored record when a token is rotated. The atomic `markUsed` script used to decode and re-encode the record with Redis's cjson, which turned empty arrays in the stored claims into `{}` and rounded large numbers. A record created without metadata also crashed the script.
  - The "used" stamp is now stored as a top-level `usedAt` field in the record. A record stamped by an earlier version is still treated as used. During a rolling upgrade, an instance still on the old version reads a token that a new instance has rotated as unused. Finish the upgrade before relying on reuse detection across instances.
  - `revokeAll` (`deleteAll`) escapes glob characters in the key prefix and fetches and deletes each SCAN page in one round trip each.

## 1.1.0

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

## 1.0.1

### Patch Changes

- b72abf8: Fix refresh-family revocation against node-redis v6.

  The Redis store walked the keyspace with `SCAN`, seeding the cursor as a number on the node-redis branch. node-redis
  typed cursors as numbers through v5 but requires a string from v6 onward, and the declared peer range
  (`redis >=4.0.0`) admits v6 — so `deleteAll`, and therefore the family revocation that runs on detected refresh-token
  reuse, failed there. The cursor is now a string for both clients, which Redis accepts either way.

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

- 9e1eb27: Initial release of `@exortek/paseto` — Platform-Agnostic Security Tokens (PASETO v4) for Node.js 22+.

  - `v4.local` — symmetric authenticated encryption (XChaCha20 + keyed BLAKE2b, encrypt-then-MAC) via `encrypt` /
    `decrypt`.
  - `v4.public` — Ed25519 signatures via `sign` / `verify`.
  - The token's `vN.purpose.` prefix binds the primitive set — there is no negotiable `alg` header, so JWT-style
    algorithm-confusion attacks are structurally impossible.
  - Registered claims as ISO 8601 datetimes (`exp` / `nbf` / `iat`) plus `iss` / `sub` / `aud`, with `clockTolerance`;
    footers and implicit assertions are authenticated.
  - `generateKey` / `generateKeyPair`; raw keys interoperate with the official PASETO wire format and Node `KeyObject`s.
  - `decode` — read a token's version / purpose / footer without a key (for `kid`-based key selection); the payload is
    never exposed unverified. Decoders reject tokens over `maxTokenSize` (default 8192 bytes) with `TOKEN_TOO_LARGE`.
  - Token-pair layer (`@exortek/paseto/token-pair`) — access + refresh with RFC 6749 §10.4 reuse detection over a
    pluggable store (`@exortek/paseto/stores`: memory, redis, custom); the access token purpose (`local` / `public`) is
    the caller's choice.
  - Verified byte-for-byte against the official PASETO v4 test vectors. Zero runtime dependencies; BLAKE2b (keyed,
    variable-length) and HChaCha20 are vendored because `node:crypto` does not expose them.
