---
'@exortek/paseto': patch
---

`encrypt` and `sign` now pass a `Buffer` or `Uint8Array` payload or footer through untouched. Before, byte input was mistaken for an object and JSON-encoded, so the token carried `{"type":"Buffer","data":[…]}` (or an object of indexed bytes plus claims) instead of the bytes you gave.
