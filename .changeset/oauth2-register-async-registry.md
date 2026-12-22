---
'@exortek/oauth2': patch
---

Dynamic client registration now awaits `registry.register`, so an async (database-backed) registry works. Before, the `201` response carried no `client_id`, and a rejected registration was never mapped to `invalid_client_metadata`. A registry that returns no client with a `clientId` now answers `500 server_error`. The `ClientRegistry` type declares the optional `register` method.
