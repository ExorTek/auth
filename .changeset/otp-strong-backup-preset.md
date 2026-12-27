---
'@exortek/otp': minor
---

New `backupPresets.strong`: 24 characters from the 30-symbol unambiguous alphabet in six groups of four, about 117.77 bits per code. At 112 bits or more, OWASP ASVS 5.0 V6.5.2 and NIST SP 800-63B-4 §3.1.2.2 accept a keyed HMAC such as `hashBackupCodes` for storage instead of a salted password hash. The default preset is unchanged.
