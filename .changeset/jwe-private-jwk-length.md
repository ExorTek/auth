---
"@exortek/jwe": major
---

**Behaviour change:** refuse an EC or OKP private JWK whose `d` does not decode to the curve's full length with `INVALID_KEY`. Node 22 (OpenSSL 3.0) imported such a key, for example `d: "AAAA"`, while newer Node versions refused it, so the same key was accepted or refused depending on the runtime. The check now runs before the import on every supported Node version.
