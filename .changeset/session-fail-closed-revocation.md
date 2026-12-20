---
'@exortek/session': minor
---

Security: revoked trusted devices and a missing `await` can no longer slip through.

- `trustedDevice.verify()` now throws `INVALID_ARGUMENT` when `revokedBefore` returns a Promise, and returns `false` when it returns anything other than a finite number, `null` or `undefined`. Previously an async `revokedBefore` (database, Redis) was silently ignored, so revoked devices kept skipping the second factor. The new `trustedDevice.verifyAsync()` awaits `revokedBefore`, and fails closed if it rejects.
- `res.clearSessionCookie()` (Express) and `reply.clearSessionCookie()` (Fastify) write the delete-cookie header before revoking. Calling it without `await` before sending the response used to throw `ERR_HTTP_HEADERS_SENT` inside a floating promise and exit the process. Callers who await still see a store failure. The session manager gains `deleteCookie()`.
