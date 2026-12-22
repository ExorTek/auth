---
'@exortek/jws': major
'@exortek/jwt': major
'@exortek/auth': major
---

`sign` (and `signDetached` / `signJson` in jws) now lets the top-level `kid`
(and `typ` in jwt) win over the same member of `options.header`, as
`@exortek/jwe` already did. Before, `options.header` silently overrode them.

Migration: only calls that pass both with different values change. Remove the
top-level option to keep the value from `options.header`.
