---
'@exortek/password': minor
---

`strength` now recognises weak patterns, so **scores for such passwords drop**: entries of a bundled 10,000-password list (SecLists, MIT), their l33t spellings and word + year / digit / symbol variants, keyboard walks, and repeated blocks. `policy({ requireMinScore })` and `assertPolicy` use the same score and may now reject passwords they accepted before. The result shape is unchanged; `weaknesses` can additionally contain `keyboard-walk`, `common-password`, `common-password-substitution` and `common-password-suffix`, and `entropyBits` is lower for patterned input.
