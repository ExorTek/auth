---
'@exortek/crypto': patch
---

Failures that used to escape as raw Node errors now carry a `CryptoError` code. A symmetric key whose size does not match the algorithm (for example a 256-bit key with `aes-128-gcm`) throws `INVALID_KEY` instead of a `RangeError`; an object that merely looks like a `KeyObject` (`{ type: 'secret' }`) is rejected with `INVALID_KEY` because key checks now use `instanceof KeyObject`; and `fingerprint` of input nested more than 64 levels throws `INVALID_ARGUMENT` instead of overflowing the stack.
