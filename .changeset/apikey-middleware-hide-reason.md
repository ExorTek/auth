---
'@exortek/apikey': minor
---

**Behaviour change.** The middleware answers every key-dependent 401 with `{ error: 'invalid_api_key' }` and a missing scope with 403 `{ error: 'insufficient_scope' }`; the bearer scheme sends `WWW-Authenticate` (RFC 6750). Before, the body named the reason (`not_found` vs `bad_secret`), an existence oracle for key ids. Set `exposeReason: true` to get the old body back; the new `onFailure(ctx, verifyResult)` hook receives the real reason for logging.
