---
'@exortek/oauth2': minor
---

A revocation store may implement an optional `isAnyRevoked(keys)`; the authorization server uses it to check an access token's `jti`, family and parent in one call, and the Redis revocation store implements it with a single `MGET`. Stores without it keep working through `isRevoked`.
