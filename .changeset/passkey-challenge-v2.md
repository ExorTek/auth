---
"@exortek/passkey": patch
---

Requires the new major of `@exortek/challenge`. Passkey challenge tokens are now minted as `chall_v2` (signed with a key derived from the secret instead of the raw secret); `chall_v1` tokens issued before the upgrade still verify. During a rolling deploy, an instance still on the previous passkey release cannot verify a `chall_v2` token minted by an upgraded instance, so a ceremony that starts on a new instance and finishes on an old one fails with `CHALLENGE_INVALID`: upgrade every instance before relying on new challenges, or keep the challenge TTL short across the deploy. A challenge store whose `incr` resolves anything other than `{ count: positive integer }` now fails the ceremony with `STORE_ERROR` instead of `CHALLENGE_ALREADY_USED`. An application that imports `@exortek/challenge` directly at the old major ends up with two copies.
