---
"@exortek/oidc": major
---

Harden the relying-party client and its login adapters.

**Breaking changes**

- **Breaking:** `createClient` refuses an option it does not know with `INVALID_ARGUMENT`. A misspelt option used to be dropped without notice.
- **Breaking:** the login adapters and the provider plugin throw `OidcError` with code `INVALID_ARGUMENT` for configuration errors, instead of `TypeError`, and refuse `cookie.sameSite: 'strict'`.
- **Breaking:** a callback without a valid flow cookie is an `OAuth2Error` with code `MISSING_STATE` and status 400, instead of a `TypeError` answered with 500.
- **Breaking:** a per-request `maxAge` / `acrValues` from `authorizeOptions` is carried in the sealed flow cookie and enforced at the callback (`AUTHENTICATION_REQUIREMENTS_NOT_MET`). A flow cookie issued by the previous version is not read; a login in progress during the upgrade has to start again.
- **Breaking:** `client.refresh` verifies an id_token in the answer as at login, and takes `{ sub }` to refuse one for another user with `SUB_MISMATCH`.
- **Behaviour change:** the login adapters no longer write the flow session into the client's `store`; the cookie carries it.
- **Behaviour change:** a callback refused as `STATE_MISMATCH`, `SESSION_MISMATCH` or `CONTEXT_MISMATCH` leaves the flow cookie in place, so a second tab or a stray link does not cancel the login in progress.

**Features**

- `createClient` takes `clientAuth` (`'post'` or `'basic'`), `requireAtHash`, `idTokenMaxAge` and `security`, and hands them to `@exortek/oauth2`.
- `endSessionUrl` builds a logout URL without `idTokenHint`; `client_id` is always sent.

**Fixes**

- The flow cookie is cleared with the attributes it was set with, so a cookie set without `Secure` is cleared too.
- `::1` is accepted as a loopback host, as in `@exortek/oauth2`.

Requires the new major of `@exortek/oauth2`: an application that also imports `@exortek/oauth2` directly must upgrade it too, or `instanceof OAuth2Error` fails across the two copies.
