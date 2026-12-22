---
'@exortek/oidc': patch
---

UserInfo no longer answers 500 for an access token granted a scope named after an `Object.prototype` member, such as `toString`, `constructor` or `__proto__`. Such scopes release no claims, and the claims of the other granted scopes are returned as usual.
