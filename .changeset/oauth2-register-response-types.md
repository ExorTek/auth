---
'@exortek/oauth2': patch
---

Dynamic client registration rejects `response_types` other than `code` with `invalid_client_metadata`. The server only implements the code flow, so a client could previously register for types it can never use.
