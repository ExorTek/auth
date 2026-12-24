---
'@exortek/jwks': minor
---

`createRemoteJWKS` now accepts an optional `fetch` function to override the global `fetch` implementation (for custom transports, DNS-pinned agents, or tests).
