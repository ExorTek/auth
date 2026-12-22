---
'@exortek/security': patch
---

`safeRedirect` normalises relative paths before accepting them. Paths whose dot segments resolve to a protocol-relative URL (`/..//evil.com`) are rejected as `protocol-relative`, and paths with an encoded `/` or `\` (`%2f`, `%5c`) are rejected as `illegal-chars`. Accepted paths are returned with dot segments resolved.
