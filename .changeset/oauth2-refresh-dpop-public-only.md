---
'@exortek/oauth2': patch
---

Refresh tokens are bound to the DPoP key only for public clients (RFC 9449 §8). A confidential client authenticates at the token endpoint already, so its refresh token no longer pins a key and the new access token is bound to the key that signs the refresh request. Introspecting a refresh token now returns `exp`.
