---
"@exortek/passkey": patch
---

An RSA credential key with a public exponent wider than 32 bits or a modulus over 8192 bits is now refused with `PUBLIC_KEY_UNSUPPORTED`. The exponent was folded into a BigInt one byte at a time with only the 64 KiB CBOR limit as a bound, so a registration with a 64 KB exponent was accepted after blocking the event loop for hundreds of milliseconds, and every later login attempt against that credential blocked it again before the signature was checked. A credential row stored with such a key (a `publicKeyBase64Url` longer than about 3 KiB) is now refused at login immediately and can be deleted.
