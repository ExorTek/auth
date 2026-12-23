---
"@exortek/oauth2": patch
---

Docs: the README no longer presents `security.fapi` as the FAPI 2.0 profile. The switch requires PAR, DPoP and a `jti` on request objects; FAPI 2.0 also needs confidential clients with `private_key_jwt` or mTLS and PS256 / ES256 / EdDSA, which are configured per client.
