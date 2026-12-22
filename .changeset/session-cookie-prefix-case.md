---
'@exortek/session': patch
'@exortek/security': patch
'@exortek/oauth2': patch
'@exortek/oidc': patch
---

Cookie name prefixes `__Host-` and `__Secure-` are now matched case-insensitively, as browsers match them (RFC 6265bis). A name such as `__host-sid` with `secure: false`, a `domain` or a `path` other than `/` now throws when the cookie is serialised. Before, it was emitted and the browser silently dropped it.
