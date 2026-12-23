---
"@exortek/oauth2": minor
---

**Breaking for callers that relied on the old fail-open behaviour: a login the provider did not actually confirm is now refused.**

- A token response that carries an `error` member, or has no non-empty `access_token`, is refused with `TOKEN_EXCHANGE_FAILED`, whatever its HTTP status. GitHub answers a bad, expired or replayed code with `200` and an `error`; that answer used to complete the login. The error code is quoted in the message only when it is a plain RFC 6749 code, and no token is copied into `details`.
- A provider answer without a usable user id is refused with the new `ErrorCode.INVALID_SUBJECT` (status `502`). The github, discord, facebook, reddit and twitter presets used to turn a missing, null, object or boolean id into the subject `"undefined"`, `"null"`, `"[object Object]"` or `"false"` and log the visitor in; all such visitors shared one subject. A numeric id (GitHub) still becomes its decimal string. The check runs for every provider, custom ones included: a `mapUser` must return `sub` as a non-empty string. A missing subject used to be reported as `SUB_MISMATCH`; that code now only means the UserInfo subject differs from the id_token subject.
- Store mode (web mode without a cookie secret): the browser binding is checked before the callback's provider `error` is read and before the stored flow is consumed. A callback link carrying someone else's `state` is refused with `SESSION_MISMATCH`, cannot put its own text into the error, and no longer burns the flow it names.
- A callback refused with `STATE_MISMATCH`, `SESSION_MISMATCH` or `CONTEXT_MISMATCH`, or one without `state`, no longer expires the flow or binding cookie, so such a link cannot cancel the login the browser has in progress.
- Express login handlers await an async `onSuccess`: its rejection now reaches `onError` (as on Fastify) instead of the app's error handler on Express 5 or an unhandled rejection that ended the process on Express 4. An error that still escapes, such as one thrown by an async `onError`, goes to `next(err)`.
