---
'@exortek/crypto': patch
'@exortek/paseto': patch
'@exortek/jwt': patch
---

The type declarations now carry the notes the docs already give: `verifyHmac` returns `false` for an upper-case hex or unpadded base64 string signature (decode it to a Buffer first), pbkdf2 and scrypt cost grows with `keyLength`, the default paseto `requireExp` applies to claims objects only, and a JWT always carries `typ` (use `@exortek/jws` for a JWS without one).
