---
"@exortek/session": minor
---

**Breaking for code that rotates while revoking: `rotate()` now fails with `SESSION_NOT_FOUND` when the user's sessions were revoked while it ran.**

`rotate()` spends the old session and then stores its successor. `revokeAllForUser()` revokes the sessions the user's index lists when it reads it. A call that landed between those two steps missed the successor, which stayed valid until its absolute expiry. With two workers on Redis this happened in about a third of the rounds. A stolen session that was being rotated survived the victim's "log out everywhere"; `revokeAllExceptCurrent()` had the same gap.

- Session records carry `authAt`, the time of the login behind them; `rotate()` keeps it.
- `revokeAllForUser()` and `revokeAllExceptCurrent()` first record a per-user cut-off (with the kept session for the latter) through the new optional store methods `setUserCutoff` / `getUserCutoff`, then revoke as before. The bundled memory and Redis stores implement them; on Redis the cut-off is `<prefix>rb:<uid>` and lives five minutes.
- After storing a successor, `rotate()` reads the cut-off. When the login predates it and the session is not the kept one, the successor is revoked and `rotate()` throws `SESSION_NOT_FOUND`. A login after the revocation is not affected. Custom stores without the two methods behave as before.
