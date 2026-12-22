---
'@exortek/passkey': patch
---

CBOR byte strings decoded from a `Buffer` are now copies. Before, they were
views over the input, so mutating it changed the decoded credential data.
