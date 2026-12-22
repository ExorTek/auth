---
'@exortek/ua': minor
---

Options are now validated, and failures throw the new `UaError` with `code === ErrorCode.INVALID_ARGUMENT` (status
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
