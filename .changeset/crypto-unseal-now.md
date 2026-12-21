---
'@exortek/crypto': patch
---

Fix: `unseal` validates `options.now`. A `NaN`, string or `-Infinity` made `now > expiresAt` false for every token, silently disabling expiry; it now throws `INVALID_ARGUMENT` unless `now` is a finite number of milliseconds (as `clockSkew` already was).
