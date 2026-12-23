---
"@exortek/ua": major
---

Released as a major version. Changes filed as minor since 1.0.4 break existing callers: `Accept-CH` and the parsed hints default to the low-entropy set (pass `hints: 'all'` for the previous behaviour), the sections of a `parse()` result are frozen, and invalid options throw `UaError` instead of being accepted. Upgrade notes: https://auth.memet.dev/ua/upgrading
