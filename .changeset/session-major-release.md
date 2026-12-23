---
"@exortek/session": major
---

Released as a major version. Changes filed as minor since 2.0.0 break existing deployments.

**Every cookie issued by 2.0.0 is refused after the upgrade.** Session cookies now carry `typ: 'sess'` and trusted-device cookies `typ: 'td'`, and each reader requires its own value. Cookies from 2.0.0 carry no `typ`: every user signs in again once, and every trusted device is forgotten, so users pass the second factor once more. There is no compatibility reader; plan the upgrade for a time when one forced sign-in is acceptable.

Also: plain logins get a browser-session cookie (only `rememberMe` sets `Max-Age`); store failures throw `SessionError` `STORE_ERROR`; `rotate()` fails with `SESSION_NOT_FOUND` when the user's sessions were revoked while it ran.

This version depends on `@exortek/crypto` 3.x. An application that also imports `@exortek/crypto` 2.x directly ends up with two copies, and `err instanceof CryptoError` does not match across them: upgrade crypto in the same step. Upgrade notes: https://auth.memet.dev/session/upgrading
