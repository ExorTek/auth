---
'@exortek/otp': minor
---

`decodeSecret`, and with it `hotp`, `totp`, `verifyHotp`, `verifyTotp` and `resynchronize`, now throws `INVALID_SECRET` for a key shorter than 10 bytes. Before, `'A'`, `'AA'` and an empty `Buffer` were accepted and every account with such a secret produced the same predictable code, so a truncated database column silently turned the second factor into a constant. 10 bytes keeps 80-bit legacy Google Authenticator secrets working; pass `minSecretBytes` (or `minBytes` to `decodeSecret`) to raise the floor, 16 or more is recommended for new secrets. Base32 secrets must also be canonical now: lengths that cannot come from whole bytes and non-zero trailing bits are refused, so one key no longer has several string forms.
