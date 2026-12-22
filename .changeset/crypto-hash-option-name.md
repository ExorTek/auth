---
'@exortek/crypto': major
'@exortek/auth': major
---

The digest is now selected by `options.hash` in every function. Before, it was
`algo` (`hash`, `hmac`, `verifyHmac`, `signValue`, `unsignValue`,
`fingerprint`), `digest` (`pbkdf2`) or `kdf` (`encryptWithPassphrase`,
`decryptWithPassphrase`).

Migration: rename the option to `hash`.

```js
hmac(data, secret, { hash: 'sha512' }); // was { algo: 'sha512' }
await pbkdf2(password, { salt, hash: 'sha256' }); // was { digest: 'sha256' }
await encryptWithPassphrase(data, pass, { hash: 'sha256' }); // was { kdf: 'sha256' }
```

The old names still work as deprecated aliases for this major. Passing `hash`
together with an old name that says something else now throws
`INVALID_ARGUMENT`. Error messages name `options.hash`. `options.algo` on
`sign`, `verify` and the ciphers is unchanged.
