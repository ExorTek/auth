---
'@exortek/password': patch
---

`passphrase({ wordList })` now validates a custom list: every entry must be a non-empty string and the list must be unique, otherwise `INVALID_ARGUMENT`. Before, an empty word crashed `capitalize` with a raw `TypeError`, and duplicates silently lowered the entropy implied by the list size.
