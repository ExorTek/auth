---
'@exortek/password': minor
---

The Unicode normalisation applied before hashing is now an option: `normalize: 'NFKC' | 'NFC' | false` on `hash` and `verify` of every algorithm, the cross-algorithm `verify` and `constantTimeVerify`, `createPepper` and `createHistory`. NFKC stays the default, so existing hashes verify unchanged. `'NFC'` is the form NIST SP 800-63B-4 §3.1.1.2 names, and `false` hashes the password as received (OWASP ASVS 5.0 V6.2.8). A hash verifies only under the form it was minted with, so pass the same value to hash and verify. Any other value throws `INVALID_ARGUMENT`.
