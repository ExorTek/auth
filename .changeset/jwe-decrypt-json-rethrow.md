---
'@exortek/jwe': patch
---

`decryptJson` rethrows an unexpected non-`JweError` raised while processing a recipient instead of masking it as `KEY_NOT_FOUND`. The fallback `KEY_NOT_FOUND` carries the last recipient error as `cause`.
