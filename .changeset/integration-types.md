---
'@exortek/apikey': minor
'@exortek/challenge': minor
'@exortek/jwt': minor
'@exortek/magic-link': minor
'@exortek/oauth2': minor
'@exortek/oidc': minor
'@exortek/opaque': minor
'@exortek/paseto': minor
'@exortek/session': minor
'@exortek/auth': minor
---

Redis client and Express app parameters are typed structurally instead of `any`: ioredis and node-redis clients (cluster clients too) and Express apps type-check as before, and a value that is clearly not one is flagged by TypeScript.
