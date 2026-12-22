---
'@exortek/oauth2': patch
---

The RP login adapters now give the flow cookie the lifetime set by `createOAuth`'s `security.maxAuthAge` instead of a fixed 10 minutes, so a longer window is no longer cut short and a shorter one no longer leaves a dead cookie behind. `cookie.maxAge` still overrides it.
