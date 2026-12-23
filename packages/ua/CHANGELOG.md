# @exortek/ua

## 2.0.0

First release of the 2.x line. It collects every change since 1.0.4; upgrade notes: https://auth.memet.dev/ua/upgrading

### Major Changes

- 6e3f539: Released as a major version. Changes filed as minor since 1.0.4 break existing callers: `Accept-CH` and the parsed hints default to the low-entropy set (pass `hints: 'all'` for the previous behaviour), the sections of a `parse()` result are frozen, and invalid options throw `UaError` instead of being accepted. Upgrade notes: https://auth.memet.dev/ua/upgrading
- af36590: **Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**
  
  The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
- bb4c43b: Options are now validated, and failures throw the new `UaError` with `code === ErrorCode.INVALID_ARGUMENT` (status
  400). Both are exported from `@exortek/ua`. A missing or odd User-Agent string or request header still never throws.
  
  These now throw where they were accepted or silently ignored before:
  
  - `parse`: `options` that is not an object (including `null`), non-object `headers`, non-boolean `clientHints`.
  - `satisfies`: a `result` or `conditions` that is not an object, or a condition that is not a string, whatever browser
    it names.
  - `createBotDetector`: `extraPatterns` that is not an array of `{ pattern: RegExp, name: string, category?: string }`.
    It now fails when the detector is created.
  - `createFingerprint` / `fingerprintRequest`: a missing input or request, non-object `headers`, non-boolean
    `includeIP` / `subnet` / `strict`, an empty or unsupported `algorithm`.
  - `uaMiddleware` / `uaPlugin`: non-boolean `clientHints` / `sendAcceptCH` / `detectBots`, an empty `attach` or
    `property`, non-function `onUnknown` / `onBot` / `onParsed`.
  - `botGuard` / `botGuardPlugin`: `allow` or `deny` that is not an array or `Set` of strings (a plain string used to
    block nothing), non-boolean `denyAll`, a `status` outside 100–599, non-function `onBlocked` / `onAllowed`, a
    `verify.resolver` without `reverse`, `resolve4` and `resolve6`.
  
  `botGuard` also treats `status: undefined` as the default 403. Errors for the `hints` and `verify` options are now
  `UaError` instead of `TypeError`.
- 0cd2aaf: The Express and Fastify middleware take a `hints` option, and the default changed: `Accept-CH` and `Vary` now name only
  `sec-ch-ua`, `sec-ch-ua-mobile` and `sec-ch-ua-platform`, and only the listed hints are parsed. Full versions, platform
  version, model, architecture and form factor are no longer requested or applied by default. Pass `hints: 'all'` for the
  previous behaviour. `ACCEPT_CH` and `VARY_CH` are unchanged.
- 452df30: The `browser`, `os`, `device`, `engine` and `cpu` sections of a `parse()` result are now frozen. `parse()` returns one cached object per UA, so a caller that assigned to `result.browser.name` changed what every later request with that UA saw. Assigning to a section now throws a `TypeError` in strict mode (ES modules) and is ignored otherwise. Copy a section with `{ ...result.browser }` before changing it.

### Minor Changes

- 0cd2aaf: The UA middleware accepts `attach` for the request property, as the other adapters do; `property` still works. The
  Express bot guard is also exported as `./middleware/bot-guard/express` (`./middleware/bot-guard` stays), and both
  Fastify plugins declare `fastify: '>=4'`.
- e1f1154: The bot guard takes an opt-in `verify` option: a claimed Google, Bing, Apple or Yandex crawler is checked by
  forward-confirmed reverse DNS, with a timeout and a bounded cache, and impostors are blocked. A failed lookup is let
  through unless `verify.onError` is `'block'`.

### Patch Changes

- 50001e9: Fastify: a bot denied by `uaPlugin` (`onBot` returning `true`) now stops the request. The hook sent the 403 but did not return the reply, so Fastify went on to the route handler whenever an `onSend` hook was still holding the response: the bot saw the refusal while the handler ran. `botGuardPlugin` was not affected.
- 5d5f41c: Read the `Sec-CH-UA-Form-Factors` client hint. It was parsed as a brand list, so every value was discarded and `device.type` never reflected the form factor. With client hints enabled, `device.type` can now be `tablet`, `mobile`, `xr`, `wearable`, `embedded` or `smarttv` as reported by the browser.
- 6f03bc7: `./package.json` is now listed in `exports`, so
  `require('@exortek/<name>/package.json')` no longer throws
  `ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
- 387f393: `createFingerprint` and `fingerprintRequest` with `subnet: true` no longer throw a `RangeError` on a malformed IPv6-like address
  with more than eight groups and a `::`. A client can put such a value in `req.ip` behind `trust proxy`. Fingerprints of
  addresses that did not throw before are unchanged.
- 80350ab: The subpaths of a package now share code through chunk files in `dist/chunks/`, so `instanceof` works across subpaths: an error thrown from one subpath matches the error class imported from another, and module state exists once. Subpaths of dependencies (for example `@exortek/jwk/import` or `@exortek/crypto/encode`) are no longer copied into the package and are imported from the installed dependency. Import paths are unchanged.
- 6358439: Fingerprint `subnet` mode no longer puts every IPv4 client behind a dual-stack listener into one subnet. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) now use the IPv4 /24, IPv6 zone ids (`fe80::1%eth0`) are dropped, and a trailing dotted quad expands to two hex groups. With `includeIP`, a mapped address now fingerprints the same as its plain IPv4 form, so stored fingerprints for such clients change once.
- d49a698: `Vary` is merged instead of replaced. The CORS layer of the Express and Fastify adapters and the `ua` Fastify plugin (and the `ua` Express middleware on a response without `appendHeader`) wrote `Vary` with a plain set, which dropped what an earlier middleware had added (`Accept-Encoding`, `Origin`, client hints). With both plugins registered a credentialed, origin-specific CORS response could leave without `Vary: Origin`, letting a shared cache serve one origin's response to another. Tokens are now unioned case-insensitively (`*` wins) on allowed, denied and preflight responses.

## 1.0.4

### Patch Changes

- 9953042: - The Express and Fastify middleware keep `req.ua` lazy: a section (`browser`, `os`, `device`, `engine`, `cpu`) is parsed only when it is first read, with Client Hints applied at that point. For a unique User-Agent where the handler reads one field, the cost drops from about 19 µs to 9 µs per request.

## 1.0.3

### Patch Changes

- 89aea87: Ship self-contained TypeScript declarations. Every package's emitted `.d.ts` referenced `@exortek/shared`
  (e.g. `import { BaseError } from '@exortek/shared/errors'`), but `@exortek/shared` is a private, never-published
  workspace package that is inlined into each bundle at build time. A TypeScript consumer therefore hit
  `Cannot find module '@exortek/shared/…'` (with `skipLibCheck` off) or silently degraded error-class types like
  `ApiKeyError` — losing its constructor signature and `.code` / `.message` — with `skipLibCheck` on.

  The build now runs a declaration-bundling pass (`rollup-plugin-dts`) after `tsc`, flattening each entry's `.d.ts` and
  inlining the `@exortek/shared` types so the shipped declarations are fully self-contained. Runtime deps and `node:*`
  stay external. No runtime or API change — types only.

## 1.0.2

### Patch Changes

- b9e0647: Publish only the package-root README, CHANGELOG and LICENSE.

  The `files` list matched those names at any depth rather than just the root, so a nested document was published
  alongside them — `@exortek/oauth2` shipped its `examples/README.md`. The entries are now anchored to the package root.

## 1.0.1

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

## 1.0.0

### Major Changes

- 16ce437: Initial release of `@exortek/ua` — high-performance User-Agent parser with browser, OS, device, engine, CPU
  detection, bot/AI crawler taxonomy, Client Hints support, request fingerprinting, and Express/Fastify middleware.
