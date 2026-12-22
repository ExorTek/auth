---
'@exortek/otp': minor
---

`parseProvisioningUri` returns `null` when the URI carries a value the rest of
the package would refuse: an `algorithm` other than SHA1 / SHA224 / SHA256 /
SHA384 / SHA512, `digits` outside 6-10, `period` outside 1-3600, or a `digits`,
`period` or `counter` that is not a plain non-negative integer. It used to
return such values as they were (`algorithm: 'MD5'`, `digits: 99`).
