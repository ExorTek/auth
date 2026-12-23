---
"@exortek/ua": major
---

**Breaking:** `botGuard` and `botGuardPlugin` refuse an `allow` or `deny` entry that is not a `BOT_CATEGORY` value, with `INVALID_ARGUMENT` at start-up. A name such as `cli` or `library` (values of `bot.type`; curl and axios are category `generic`) or a misspelt category used to be accepted and matched no bot, so the guard blocked nothing.
