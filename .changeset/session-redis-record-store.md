---
'@exortek/session': patch
'@exortek/apikey': patch
---

The session Redis store now runs on the same record store as the other packages (same key layout).

- `session`: a sid that was `put` again under another user no longer shows up in, or gets revoked with, the old user's
  sessions.
- `apikey`: a revocation tombstone that cannot be parsed now keeps the key revoked instead of being ignored.
