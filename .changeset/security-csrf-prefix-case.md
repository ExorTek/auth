---
'@exortek/security': patch
---

The CSRF cookie name warning now matches the `__Host-` prefix case-insensitively, as browsers do. A name such as `__host-csrf` no longer warns.
