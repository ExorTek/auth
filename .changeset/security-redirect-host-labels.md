---
'@exortek/security': patch
---

`safeRedirect` rejects absolute URLs whose hostname is not a valid DNS name or IP literal, with reason `host`. The URL parser accepts `*`, `_` and a trailing dot in hostnames, so `https://*.example.com/` used to match the `*.example.com` allowlist entry.
