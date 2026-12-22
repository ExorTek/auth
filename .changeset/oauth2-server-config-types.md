---
'@exortek/oauth2': patch
---

The `ServerConfig` type now declares `jarm`, `device`, `introspection` and `authorizationDetailsTypes`, and `Endpoints` declares `registration`, so TypeScript no longer rejects these supported options.
