---
'@exortek/oauth2': patch
---

A custom client store no longer has each record fully re-validated on every lookup: the validated client is cached per `clientId` and reused while the record is unchanged.
