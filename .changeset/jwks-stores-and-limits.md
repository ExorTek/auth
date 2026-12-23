---
"@exortek/jwks": major
---

Remote key sets: fetch limits and URL schemes.

**Breaking changes**

- **Breaking:** `createRemoteJWKS` refuses `timeout: 0`, `maxResponseSize: 0` and a `timeout` above 2147483647 ms with `INVALID_ARGUMENT`. A 0 ms timeout aborted every fetch and a 0-byte cap refused every body.
- **Breaking:** remote fetches refuse a URL whose scheme is not `http:` or `https:` (for example `data:` or `blob:`) before any request. A `304` response is handed to the caller instead of being reported as a redirect, and a JSON body that starts with a UTF-8 byte order mark now parses.
- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
