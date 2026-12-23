---
"@exortek/apikey": minor
"@exortek/auth": minor
"@exortek/challenge": minor
"@exortek/crypto": minor
"@exortek/jwe": minor
"@exortek/jwk": minor
"@exortek/jwks": minor
"@exortek/jws": minor
"@exortek/jwt": minor
"@exortek/magic-link": minor
"@exortek/oauth2": minor
"@exortek/oidc": minor
"@exortek/opaque": minor
"@exortek/otp": minor
"@exortek/paseto": minor
"@exortek/passkey": minor
"@exortek/password": minor
"@exortek/security": minor
"@exortek/session": minor
"@exortek/ua": minor
---

**Breaking for installs on Node.js 22.0 to 22.9: every package now declares `"engines": { "node": ">=22.10.0" }`.**

The packages declared Node 22.0 as their floor, but `@exortek/passkey` relies on `X509Certificate#validFromDate` / `#validToDate`, which arrived in Node 22.10, and on earlier 22.x releases silently skipped certificate validity checks (now fixed with a fallback). The declared floor is now the one the code is written for; package managers that enforce `engines` refuse an install on an older Node.
