---
'@exortek/challenge': patch
'@exortek/jwt': patch
'@exortek/magic-link': patch
'@exortek/oauth2': patch
'@exortek/opaque': patch
'@exortek/paseto': patch
'@exortek/security': patch
---

Reduce per-request and sweep hot-path overhead: read mTLS peer certificates lazily via `getPeerX509Certificate()`, build the `metadataDocument()` once and hand each caller a copy, and sweep in-memory bounded maps incrementally.
