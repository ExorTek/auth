---
'@exortek/oauth2': minor
---

Add opt-in `cookie.perFlow` to the RP login middleware so concurrent cookie-mode logins use `<name>.<state-prefix>` cookies and no longer overwrite each other across tabs, clearing each flow's own cookie on success and failure. Also add an opt-in `usedStates` store option to reject replayed callbacks with `STATE_MISMATCH` for `security.maxAuthAge` even if a cookie-clearing header is lost.
