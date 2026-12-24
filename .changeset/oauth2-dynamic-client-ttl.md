---
'@exortek/oauth2': minor
---

Add an opt-in `registration.clientTtl` option to `createServer` so dynamically registered clients return `client_secret_expires_at` and are rejected and evicted once expired.
