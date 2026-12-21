---
'@exortek/jws': patch
'@exortek/jwe': patch
'@exortek/jwt': patch
---

Move the compact-token split and payload decode helpers into `internal/`. The `@exortek/jws/decode` and `@exortek/jwe/decode` bundles no longer export the undocumented `_splitCompact` and `_decodePayload` names. They were not part of the documented API.
