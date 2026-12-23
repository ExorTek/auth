---
"@exortek/crypto": major
---

Durations outside the Date range are refused.

**Breaking changes**

- **Breaking:** a duration option whose value lies outside the range of a JavaScript `Date` (more than 8.64e15 ms, for example `'99999999999999999999y'` or a string of 400 digits) is refused with `INVALID_ARGUMENT`. It used to give an expiry of `Infinity` or a meaningless timestamp.

**Fixes**

- The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
