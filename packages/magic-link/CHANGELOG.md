# @exortek/magic-link

## 4.0.0

First release of the 4.x line. It collects every change since 3.0.0; upgrade notes: https://auth.memet.dev/magic-link/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 3.0.0 break existing callers: an absolute `redirectTo`, an `http:` `baseUrl` and an `expiresIn` above 24 hours throw; store errors become `STORE_ERROR`; a full memory store throws `STORE_FULL`; the Redis store needs Redis 6.0 or later.
  
  New links use the `mlink_v2` format, which 3.0.0 cannot verify. During a rolling deploy, a link issued by an upgraded instance fails on an instance that still runs 3.0.0: finish the rollout before you rely on new links. Upgrade notes: https://auth.memet.dev/magic-link/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**
  
  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- 22969f5: A failing store is now reported the same way by every function, custom stores included.
  
  **Behaviour change.** Functions that used to let the store's own error escape now throw the package error with
  `code: 'STORE_ERROR'` and the original on `err.cause`. If you catch driver errors around these calls, read `err.cause`.
  
  - `apikey`: `revokeApiKey`, `revokeAllForUser`, `listApiKeys`, `rehashApiKey`.
  - `magic-link`: `createMagicLink` (rate counter and pending-link trim), `listPendingForEmail`, `revokeAllForEmail`.
  - `session`: every manager call that reaches the store. `sessions.store` still returns your object.
  - `opaque`: `create` and `revoke` throw `STORE_ERROR`, or the new `STORE_FULL` (503) when the store is at capacity.
    `verify` no longer rejects: it resolves `{ valid: false, reason: 'store_unavailable' }`. The introspection handler
    passes the `OpaqueError` to `onError`.
  
  `@exortek/opaque` `create` also rejects an `expiresIn` that does not parse or is not positive with `INVALID_ARGUMENT`;
  `0` or a negative value used to mint an already expired token.
- 3bd8662: Security: the memory store no longer loses pending links or locks issuance under a flood.
  
  - A pending link is never evicted. Previously, once `maxRecords` was reached the oldest record was dropped, so a flood of requests turned a victim's link into `not_found`. The store now reclaims consumed and expired records, and otherwise refuses the new record.
  - Rate counters past their `maxPerEmail` cap are protected and counters under it can be evicted, so 10 000 distinct emails no longer lock every `createMagicLink` call. `memoryStore({ maxRateKeys })` sizes the counter table.
  - A full store surfaces as the new `MagicLinkError` code `STORE_FULL` (status 503), separate from `STORE_ERROR`. **Behaviour change:** code that handled a full store as a generic error should handle `STORE_FULL`.
  - New opt-in `maxPendingPerEmail` on `createMagicLink` revokes the oldest pending links beyond the cap. Nothing is revoked unless you set it.
- 452df30: **Behaviour change.** `createMagicLink` refuses an `expiresIn` above `maxExpiresIn` (default `'24h'`), so a typo like `'365d'` cannot mint a year-long login link. Raise the ceiling explicitly for longer links. The option docs now say a bare number is milliseconds.
- 452df30: **Behaviour change.** `createMagicLink` accepts `redirectTo` only as a same-origin path (`/dashboard`) unless its origin is listed in the new `allowedRedirectOrigins`; absolute URLs, `//host`, `javascript:`, backslashes and control characters throw `INVALID_ARGUMENT`. `baseUrl` must be `https:` (`http:` only for localhost or with `allowInsecureBaseUrl`). Before, a forgotten check in the caller turned the stored `redirectTo` into a post-login open redirect. The email digest comparisons are timing-safe.

### Minor Changes

- 22969f5: `listPendingForEmail` and opaque `verify` accept `now`, the testing clock override the neighbouring functions already
  take.
- 6065968: Separate the signing key from the email-hashing key. The secret was used directly for both the token tag and the `eh` email hash; two sub-keys are now derived from it (`HMAC(secret, 'exortek/magic-link/v2/sig')` and `HMAC(secret, 'exortek/magic-link/v2/email')`), and new tokens carry the `mlink_v2` prefix.
  
  Compatibility:
  
  - `mlink_v1` links issued before the upgrade still verify until they expire, including links with a custom `prefix`. No store migration is needed.
  - `DEFAULT_PREFIX` is now `'mlink_v2'`. Passing `prefix: 'mlink_v1'` is treated as the default, so new links are `mlink_v2`.
  - `hashEmailValue(secret, email)` returns the new keyed hash, so its output differs from earlier releases. Recompute any value you stored from it.
  - Older releases cannot verify new links. During a rolling deploy, a link minted by an upgraded instance fails on one that has not been upgraded yet.

### Patch Changes

- a63b116: Redis stores: two stores that share a `keyPrefix` no longer share, and empty, each other's per-user index.
  
  The session, API-key, magic-link and OAuth refresh-token stores keep an index set per owner at `<keyPrefix><indexPrefix><value>`. The session and API-key stores both use `u:`. An application that gave both the same `keyPrefix` got one set holding session ids and API-key ids, and every read of it removed the other store's ids as stale. After that, `revokeAllForUser` of either store revoked nothing, `listByUser` was empty and `countActive` reported 0, without any error.
  
  The index set is now named per store kind: `<keyPrefix>u:sess:<uid>`, `<keyPrefix>u:apikey:<userId>`, `<keyPrefix>e:mlink:<email>`, and `u:refresh:<familyId>` under the OAuth refresh-token prefix. For this release the set under the old name is still read (never written), so index entries written before the upgrade stay reachable; an entry whose record belongs to another store is skipped instead of removed. Each index read now sends one extra `SMEMBERS` / `SCARD` for the old set, in parallel.
  
  Redis record updates that do not start from a record the caller just read (API-key `update`, OAuth refresh-token updates) now write through a compare-and-set script and retry when the record changed in between, so two updates that cross both land.
- 9d56ecb: Redis `consume` / `revokeByEmail` no longer re-encode the record through `cjson`, which turned empty arrays in
  `metadata` into objects and rounded long numbers in the stored record.
  
  Needs Redis server 6.0 or later (`SET … KEEPTTL`), as the oauth2, security and shared Redis stores already do.
- 9d56ecb: The memory store now behaves like the Redis store in three edge cases: a record put without `expiresAt` lives 60 s
  instead of forever, `put` rejects a record without a string `id`, and `revokeByEmail` no longer counts records that
  already expired.
- 9d56ecb: The memory stores reject invalid `sweepMs` (and, for magic-link, `maxRecords`) values with the package error instead of
  accepting them: `sweepMs: 0` used to start a 1 ms timer and `maxRecords: 0` refused every link.
  
  `@exortek/opaque`: the memory store now also exposes `_stop()`, the name the other packages use. `stop()` keeps working.
- f04ac7e: `memoryStore` now rejects an invalid `maxRateKeys` with `MagicLinkError` `INVALID_ARGUMENT` instead of a `TypeError`.
- 2d65912: The Redis store's `revokeByEmail` now works when destructured from the store object. Before, it threw a `TypeError`.
- f04ac7e: Redis store: EVAL failures are now `STORE_ERROR` (500, driver error on `cause`) instead of `INVALID_ARGUMENT`. Other failing Redis commands, `consume` included, also reject with `STORE_ERROR` instead of the raw driver error.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 1f6fbbb: The in-memory counter store now throws a typed error (`code: 'STORE_FULL'`) instead of a bare `Error` when every slot holds a live key. Live keys are still never evicted.
- 33065ab: Fix: the Redis per-owner index set (magic-link's per-email `e:` set) now expires with the records it lists. It was created without a TTL, so it grew for as long as the key existed in Redis. The set's lifetime is raised to the longest TTL of the records added to it and never shortened, and entries for expired records are still pruned lazily on read.
- eb14065: Declare `ioredis` and `redis` as optional peer dependencies (the Redis stores accept either client) and export `./package.json`, matching `@exortek/session` and `@exortek/paseto`.

## 3.0.0

### Major Changes

- d370002: - Email addresses are trimmed and lower-cased before indexing, rate limiting, hashing and lookup, so case variants no longer get separate rate-limit budgets or escape `revokeAllForEmail`.
  - The memory store sweeps expired links and is bounded (`maxRecords`, default 100,000); its rate-limit counters are never evicted while live.
  
  **Migration:** links issued to a mixed-case address before upgrading are not found by `listPendingForEmail` / `revokeAllForEmail`.

### Patch Changes

- 9953042: - Duration strings whose unit is the name of an `Object.prototype` member (for example `'1constructor'`) now throw instead of resolving to `NaN`.
- 9953042: - When a record is stored again under the same id with a different owner (`userId` / `email`), the previous owner no longer lists it, and per-owner bulk revocation (`revokeAllForUser`, `revokeByEmail`) no longer reaches it.

## 2.1.3

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 2.1.2

### Patch Changes

- 99962b6: Fix two defects in the Redis store's `consume`.

  `consume` and `revokeByEmail` issued their Lua call in the `ioredis` argument form for every client, so both failed
  outright against node-redis — despite the module documenting node-redis as a supported client. They now go through the
  shared dialect-aware helper.

  Separately, and on every client: the script treated a record whose `consumedAt` was explicitly `null` as already
  consumed, because Redis's cjson decodes a JSON null to a truthy value. A link stored that way could never be redeemed.
  `create()` omits the field, so the default flow was unaffected, but `consumedAt` is part of the documented record
  shape and normalising an absent field to `null` is a common round-trip.

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

- 0a94f13: Smaller bundles — the internal argument-guard helpers are now tree-shakeable.

  Each package bundles the guard helpers it uses. They were previously built as one object holding all fourteen, which a
  bundler cannot take apart, so every package shipped all of them regardless of how many it called. They are now
  individually importable, and each package pulls in only what it uses.

  No API change: the errors, codes and messages raised by argument validation are identical. Published bundles shrink by
  roughly 7-18% depending on the package.

- 828f4ae: Fix Redis TTL and Lua handling so both supported clients behave the same.

  The internal helper that writes a key with an expiry tried the `ioredis` argument form and fell back only if it threw.
  node-redis does not throw on that form — it accepts the call and stores the key with **no expiry at all**, so the
  fallback never ran and the TTL was silently dropped. Anything given a lifetime through this path never expired on
  node-redis: OAuth 2 authorization codes, PAR request URIs and device codes among them.

  The shared counter behind `challenge` and `magic-link` rate limiting had the same problem in its Lua call, where it
  surfaced as a failure rather than silence, and let the driver's own error escape instead of the package's.

  Both now dispatch on the detected client, and counter failures are reported as the calling package's error type with a
  `code` you can branch on.

## 2.1.1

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

## 2.1.0

### Minor Changes

- c587ef8: Add `customStore(impl)` — wrap your own `MagicLinkStore` implementation with validation (fails at
  construction time if `put`/`getById`/`consume` are missing) and transparent sync/async wrapping.
  `incrRate`/`listByEmail`/`revokeByEmail` are passed through only when your implementation provides them.

### Patch Changes

- 40fc707: Docs: document the previously-undocumented `listPendingForEmail` and `revokeAllForEmail` functions; align
  README structure (badges, `Why`, `Highlights`, `Links`) with the rest of the `@exortek/*` packages.

## 2.0.1

### Patch Changes

- 689cf87: Remove workspace-only `devDependencies` from published package.json — `@exortek/shared` no longer appears as
  `"0.0.0"` on the npm registry.

## 2.0.0

### Initial release

- **`createMagicLink(options)`** — mint an HMAC-signed short-lived token and the URL to embed in a "sign in" email. The
  package deliberately does not send emails — you keep control of the mail driver (Sendgrid / Resend / SES / SMTP).
- **`verifyMagicLink(token, options)`** — HMAC-verify + expiry + single-use consume in one call. Never throws on a bad
  token; returns `{ valid: true, email, redirectTo?, metadata? }` or `{ valid: false, reason }` across a 9-case reason
  catalogue.
- **`consume: true` by default** — a magic link is one-shot. Flip to `false` for a two-phase preview → confirm flow.
- **Email hashing** — `hashEmail: true` by default. The token payload carries `SHA-256(secret ‖ email)` so
  `expectedEmail` can short-circuit a wrong-email reject before touching the store, and a poisoned store row swapping
  the email surfaces as `email_binding_mismatch`. Turn off for a shorter token.
- **`maxPerEmail: { count, window }`** — opt-in per-email rate limit built into `create`, using the same store's
  `incrRate`. Prevents a spammer from hitting your mail budget without external rate-limit infra.
- **Configurable prefix** — default `mlink_v1`; override to brand the wire format (`login_v1`, `myapp_v1`, …).
- **`listPendingForEmail(email)`** / **`revokeAllForEmail(email)`** — for "resend last email" flows and
  account-lifecycle events (password reset, deletion).
- **Stores:** `memoryStore()` (Map with deep-clone semantics) and `redisStore(client, options?)` (JSON blob + SADD-set
  per email + Lua CAS `consume` + Lua INCR-with-PEXPIRE `incrRate`) under `@exortek/magic-link/stores`.
- **Errors:** `MagicLinkError` + `ErrorCode` catalogue (`INVALID_ARGUMENT` / `INVALID_SECRET` / `INVALID_PREFIX` /
  `RATE_LIMITED` / `STORE_ERROR`). Expected verify failures return `{ valid: false, reason }`, not exceptions.
