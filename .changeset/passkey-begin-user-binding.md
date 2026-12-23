---
"@exortek/passkey": minor
---

**Breaking for callers that pass `userId` to `authentication.begin` and a credential without `userId` to `finish`: such a login is now refused.**

`authentication.begin({ userId })` binds the challenge to a user, but `finish` only checked that binding when `expectedUserId` was passed again. A step-up flow that started the ceremony for the pending user and looked the credential up by `response.id` completed with any user's passkey, so someone who knew the victim's password could pass the second step with their own passkey. When the challenge names a user and `expectedUserId` is not passed, `finish` now requires `credential.userId` to equal that user: another user's credential raises `CREDENTIAL_MISMATCH`, and a credential without `userId` raises `INVALID_ARGUMENT`. The result carries the new `userId` field. Challenges issued without `userId` behave as before.
