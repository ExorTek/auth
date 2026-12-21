---
'@exortek/oauth2': patch
---

Fix: `pasetoIssuer` handed the access-token lifetime to `@exortek/paseto` as a bare number of seconds, which paseto reads as milliseconds, so a `10m` lifetime minted tokens that expired after 600 ms (while `expires_in` advertised 600 s). The lifetime is now passed with a unit.
