---
'@exortek/challenge': minor
'@exortek/passkey': patch
---

**Behaviour change.** `createChallenge` refuses an empty-string `userId`, `method`, `step` or `nextStep` with `INVALID_ARGUMENT`, and `verifyChallenge` refuses an empty `expectedUserId`, `expectedMethod`, `expectedStep` or `expectedNextStep`. Before, `createChallenge({ userId: '' })` silently dropped the field, so a later `expectedUserId: ''` could never match. `@exortek/passkey` rejects an empty `user.id` / `userId` / `expectedUserId` with its own `PasskeyError`.

The docs now say plainly that the challenge token is signed, not encrypted: its payload (`userId`, `ip`, `ua`, `metadata`) is readable by whoever holds it, so keep it server-side or in an encrypted cookie.
