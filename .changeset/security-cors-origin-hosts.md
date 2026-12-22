---
'@exortek/security': minor
---

`cors` accepts `originHosts`: hostnames (or `*.hostname`) matched against the parsed `Origin`, `https` only, any port.
It adds to `origin`, and is the whole allowlist when `origin` is omitted.
