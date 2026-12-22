---
'@exortek/crypto': patch
---

`encode.base64url.decode` (and `verify` / `verifyHmac` with `encoding:
'base64url'`) now refuse a wrong number of `=` padding characters, such as
`'QUJD=='` or `'QQ='`. Unpadded and correctly padded input still works.
