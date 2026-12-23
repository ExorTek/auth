---
"@exortek/password": patch
---

The fetch helper behind the breached-password lookup refuses a fetch limit that would switch its guard off, and no longer reports a `304` response as a redirect. `createHibpClient` already validated `endpoint`, `maxBytes` and `timeoutMs`, so its options are unaffected.

The published `dist` no longer carries the per-file declaration files that no export points to; some of them imported the unpublished `@exortek/shared`. The declaration entry points are unchanged apart from removed duplicates.
