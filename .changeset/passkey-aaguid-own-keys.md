---
'@exortek/passkey': patch
---

`lookup()` from `@exortek/passkey/aaguid` returns `null` for `Object.prototype` keys such as `constructor` or `__proto__` instead of returning the inherited value. Its return type is now `{ name: string } | null` (was `any`), and `table` is typed as a `Record<string, { name: string }>`.
