---
'@exortek/oauth2': patch
---

The authorization endpoint now answers a malformed request (invalid JSON body, non-object descriptor) with a rendered `400 invalid_request`, like the other endpoints, instead of throwing.
