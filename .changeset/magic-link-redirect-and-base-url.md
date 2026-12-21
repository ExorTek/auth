---
'@exortek/magic-link': minor
---

**Behaviour change.** `createMagicLink` accepts `redirectTo` only as a same-origin path (`/dashboard`) unless its origin is listed in the new `allowedRedirectOrigins`; absolute URLs, `//host`, `javascript:`, backslashes and control characters throw `INVALID_ARGUMENT`. `baseUrl` must be `https:` (`http:` only for localhost or with `allowInsecureBaseUrl`). Before, a forgotten check in the caller turned the stored `redirectTo` into a post-login open redirect. The email digest comparisons are timing-safe.
