---
"@exortek/oidc": major
---

Durations and the fetch rules of the new `@exortek/oauth2` major.

**Breaking changes**

- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with an error (`INVALID_ARGUMENT` where the option is validated up front; a plain `Error` from the remaining call sites). It used to give an expiry of `Infinity` or a meaningless timestamp.
- This release requires the new major of `@exortek/oauth2`, which refuses non-http(s) URLs and invalid fetch limits. An application that also imports `@exortek/oauth2` directly must upgrade it too, or it ends up with two copies and `instanceof` checks fail across them.

**Fixes**

- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
