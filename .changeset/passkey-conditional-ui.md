---
'@exortek/passkey': minor
---

`authentication.begin({ conditional: true })` now always sends an empty
`allowCredentials`, so autofill can offer any discoverable passkey; a list you
pass with it is ignored. `registration.finish` returns `residentKey`, the
client-reported `credProps.rk`.
