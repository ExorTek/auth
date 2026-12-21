---
'@exortek/crypto': minor
---

`verifyHmac` and `verify` (asymmetric) now decode string MACs and signatures strictly. Before, `Buffer.from` silently stopped at the first invalid hex character and ignored whitespace, mixed alphabets and non-canonical trailing bits in base64, so `mac + '!!junk'`, a MAC with embedded newlines, or a base64url MAC passed as base64 all verified — letting anything keyed on the wire string (replay caches, deny lists) be bypassed by respelling the same value. Any value that is not the canonical spelling of its bytes now returns `false`.
