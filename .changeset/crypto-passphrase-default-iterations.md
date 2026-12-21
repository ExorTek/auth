---
'@exortek/crypto': patch
---

`encryptWithPassphrase` / `decryptWithPassphrase` now default `iterations` to the floor of the chosen `kdf` (210,000 for `sha512`, 600,000 for `sha256` and `sha384`). Before, the single 210,000 default was below the `sha256` / `sha384` floor, so those digests always threw `INVALID_ARGUMENT` unless `iterations` was passed explicitly. The default `sha512` behaviour is unchanged.
