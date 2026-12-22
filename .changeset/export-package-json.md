---
'@exortek/auth': patch
'@exortek/crypto': patch
'@exortek/oauth2': patch
'@exortek/oidc': patch
'@exortek/otp': patch
'@exortek/passkey': patch
'@exortek/security': patch
'@exortek/ua': patch
---

`./package.json` is now listed in `exports`, so
`require('@exortek/<name>/package.json')` no longer throws
`ERR_PACKAGE_PATH_NOT_EXPORTED`. Every published package now does this.
