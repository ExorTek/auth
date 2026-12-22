---
'@exortek/oauth2': patch
---

Dynamic client registration reads the initial access token like the other packages read a Bearer header: extra spaces after `Bearer` are accepted, and a header with anything after the token is refused instead of truncated.
