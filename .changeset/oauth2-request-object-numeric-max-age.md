---
'@exortek/oauth2': patch
---

Authorization server: a numeric `max_age` in a signed request object (direct or pushed) is no longer refused. OIDC Core §6.1 makes request object claims JSON values, so it arrives as a number.
