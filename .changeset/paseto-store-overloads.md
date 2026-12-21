---
'@exortek/paseto': patch
---

`createStore` now carries per-kind `@overload` types (memory / redis / custom), so the options argument is checked against the chosen kind. Types only; no runtime change.
