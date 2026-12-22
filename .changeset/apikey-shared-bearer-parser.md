---
'@exortek/apikey': patch
---

The middleware reads the `Authorization` header with the same Bearer parser as the rest of the toolkit: the scheme and the key must be separated by a space, not a tab.
