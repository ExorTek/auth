---
'@exortek/oidc': minor
'@exortek/oauth2': minor
---

`@exortek/oidc/client`: `handleCallback` now returns the UserInfo response itself as `userinfo`. It used to return the
`id_token` claims with UserInfo merged over them, so `userinfo` also carried `iss`, `aud`, `exp` and `nonce`. The merged
set is still on `user.raw`, and the `id_token` payload on `claims`. `userinfo` is `undefined` when the provider has no
UserInfo endpoint.

`@exortek/oauth2`: the callback result also carries `idTokenClaims` and `userinfo`.
