---
"@exortek/oidc": patch
---

Docs: the README login-adapter sample passes the required `cookie.secret`. Without it `mountOidcLogin` and `oidcLoginPlugin` refuse to start (`cookie.secret (>= 32 bytes)`), and the sample's `onSuccess` used a `req` it did not receive. It now takes `({ req, res, claims })`, and the README says the secret is required and that `seal: 'jwe'` also encrypts the flow cookie.
