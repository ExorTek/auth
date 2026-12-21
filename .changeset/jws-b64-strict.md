---
'@exortek/jws': minor
---

Handle RFC 7797 `b64` strictly and consistently. Fail-closed changes: `verify`, `verifyDetached` and `decode` now reject a non-boolean `b64` and a `b64: false` header whose `crit` does not list `b64` (`INVALID_HEADER`); `verifyJson` rejects `b64: false` with `CRIT_UNSUPPORTED` instead of verifying it as if the payload were base64url. `sign`, `signDetached` and `signJson` now throw `INVALID_HEADER` when `options.header` contains `alg`, `crit` or `b64` (use the dedicated options; `alg` was previously ignored silently).
