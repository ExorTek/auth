---
'@exortek/security': minor
---

`getClientIp` now emits a one-time process warning (`EXORTEK_SECURITY_TRUST_PROXY_TRUE`) when called with `trustProxy: true` and no `proxyCount`, recommending an explicit IP/CIDR list in `trustProxy` or a hop count in `proxyCount`.
