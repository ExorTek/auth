---
'@exortek/oauth2': patch
---

The Express login adapter now appends its flow cookies instead of replacing the `Set-Cookie` header, so cookies set earlier in the middleware chain are no longer dropped.
