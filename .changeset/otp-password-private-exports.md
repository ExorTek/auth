---
'@exortek/otp': major
'@exortek/password': major
'@exortek/auth': major
---

Internal helpers are no longer exported from public subpaths. They were never
documented as API.

- `@exortek/otp/hotp` no longer exports `_hotpFromKey` or `_verifyHotpForward`.
  The subpath exports `hotp`, `verifyHotp` and `resynchronize`.
- `@exortek/password/bcrypt` no longer exports `preparePasswordForBcrypt`.
