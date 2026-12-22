---
'@exortek/oauth2': patch
---

Make the replay key for client assertion and request object `jti` values unambiguous. A client id containing `:` could
share a record with another client, so one of them had a fresh `jti` refused as a replay. The key format changes, so
replay records start over once on upgrade: a `jti` used just before the upgrade is accepted one more time within its
remaining lifetime (at most five minutes).
