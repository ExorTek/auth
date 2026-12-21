---
'@exortek/crypto': patch
---

Option tables ignore inherited `Object.prototype` keys. `token(32, { encoding: 'constructor' })` used to return a Number object with no randomness, and `algo: 'constructor'` escaped as a raw `TypeError`; both now fail with a coded `CryptoError`.
