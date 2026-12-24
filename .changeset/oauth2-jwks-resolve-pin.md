---
'@exortek/oauth2': minor
---

`createServer` now accepts `security.resolveJwksHost` (default `false`): when enabled, client `jwks_uri` fetches resolve all DNS addresses beforehand, refuse the fetch if any address is private, loopback, or link-local, and pin the HTTPS connection to a checked address while preserving TLS hostname verification. Requires the new `@exortek/jwks` minor that adds the `fetch` option to `createRemoteJWKS`.
