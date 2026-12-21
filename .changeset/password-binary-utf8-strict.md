---
'@exortek/password': minor
---

Binary (`Buffer` / `Uint8Array`) passwords must now be valid UTF-8. Before, invalid bytes were silently replaced with U+FFFD, so distinct byte strings such as `ff 41 42 43` and `fe 41 42 43` produced the same hash. Invalid input now throws `INVALID_ARGUMENT`; hex- or base64-encode binary secrets into a string first.
