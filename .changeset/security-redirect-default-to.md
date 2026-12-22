---
"@exortek/security": patch
---

`safeRedirect` and `createSafeRedirect` now refuse a `defaultTo` that can send the browser to another site, and throw `INVALID_ARGUMENT`: protocol-relative values (`//evil.com`, or `/..//evil.com` once dot segments resolve) and values containing backslashes, whitespace or control characters. Before, only the leading `/` was checked, so such a fallback turned every rejected input into an off-site redirect. Percent-encode spaces if your fallback path has any.
