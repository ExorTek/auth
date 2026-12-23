---
"@exortek/jwks": major
---

Gate every fetch, keep keys through a failed reload, keep secrets out of errors, and agree on curves with jwk.

- **Breaking:** `allowHost` is awaited before every fetch and only `true` passes; an async gate used to pass every host (a Promise is truthy), and a truthy non-boolean or a throwing gate now refuses (`INVALID_ARGUMENT`).
- **Breaking:** a URI with a username or password is refused at creation (`INVALID_ARGUMENT`; use `options.headers`). Such a URI never worked and put the secret into every error.
- **Breaking:** `maxResponseSize`, `timeout`, `cooldownMs`, `maxCacheKeys` must be non-negative integers and `cacheTtl`, `maxStale`, `gracePeriod` non-negative durations (`INVALID_ARGUMENT`). A string limit switched the cap off.
- **Breaking:** a remote key that validates but cannot be imported is `JwksError` `KEY_NOT_FOUND` with `cause` (was a raw `JwkError`), is dropped from the cache and reported to `onInvalidKey`; an error thrown by `onInvalidKey` no longer replaces it.
- **Breaking:** the local key set's `resolve()` refuses keys that are not for signature verification (`use` / `key_ops`), and key generation and `rotate` refuse a curve outside the alg's list (ES256 + P-384); `addKey` accepts Ed448 for EdDSA.
- **Behaviour change:** `reload()` keeps the working key set until the new fetch succeeds; it used to drop it first, so a failed reload failed every verification for at least `cooldownMs`.
- **Behaviour change:** `FETCH_FAILED` carries the original error as `cause`; the message no longer includes its text (Node puts the full URL there).
- The remote key set is indexed by `kid` once per fetch.
