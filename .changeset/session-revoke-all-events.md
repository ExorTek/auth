---
"@exortek/session": major
---

**Behaviour change:** `revokeAllForUser` and `revokeAllExceptCurrent` now fire `onRevoke(sid, reason)` once for each revoked session, with that session's id. They used to fire once in total with a made-up first argument (`user:<uid>` or `user:<uid>:except:<sid>`), so an audit log keyed by session id recorded a value that was not one and never saw the individual sessions. An `onRevoke` handler that parsed the `user:` form must now expect real session ids. When `onRevoke` is set, both calls read the user's sessions once before revoking them; the sessions reported are the ones live when the call started.
