---
'@exortek/passkey': minor
---

Attestation certificate chains are checked more strictly (RFC 5280 §6.1.3). By default `registration.finish` now refuses a chain certificate that carries an unrecognised **critical** extension or a duplicated extension, that is signed with SHA-1 / MD5, or that holds an RSA key under 2048 bits, and an anchor matched by issuer lookup must be inside its validity window. Trust anchors themselves are never judged on their algorithm.

This is a behaviour change for authenticators whose certificates trip one of these checks: pass `allowCriticalExtensions: ['<oid>']` and/or `allowWeakCertAlgorithms: true` to `registration.finish` to accept them. The same two options exist on `x509/chain` `verifyChain`.
