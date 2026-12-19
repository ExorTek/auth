---
'@exortek/passkey': minor
---

Security: stop trusting client-supplied values the assertion does not sign, and tighten origin checks.

- `authentication.finish` returned `response.userHandle` as part of a verified result, but the signature does not cover it. An app that looked the user up by the returned handle could be made to log in as someone else. `userHandle` is now returned only when it matches the `credential.userHandle` you stored, and `userHandleVerified` says so. `registration.finish` now returns the `userHandle` to store. **Behaviour change:** pass `returnUnverifiedUserHandle: true` to get the raw value back; identify users from your stored credential row either way.
- A `RegExp` `expectedOrigin` must now match the whole origin. `/https:\/\/example\.com/` used to accept `https://example.com.attacker.net`. **Behaviour change:** patterns that relied on substring matching must say so explicitly (for example with `.*`).
- Cross-origin ceremonies now check `topOrigin`. **Behaviour change:** with `allowCrossOriginCeremony: true`, a cross-origin response needs `expectedTopOrigin` (string or array) and is refused with `ORIGIN_MISMATCH` otherwise; `allowAnyTopOrigin: true` restores the old behaviour. Both `finish` results now include `clientData: { origin, crossOrigin, topOrigin }`.
