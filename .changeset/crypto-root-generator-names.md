---
'@exortek/crypto': major
'@exortek/auth': major
---

The package root no longer exports `hex`, `base64`, `base64url`, `crockford`
or `base58` as flat names. They were the random generators, while
`@exortek/crypto/encode` uses the same five names for the codecs.

Migration:

```js
// before
import { base64url } from '@exortek/crypto';
base64url(32);

// after
import { random } from '@exortek/crypto';
random.base64url(32);
// or: import { base64url } from '@exortek/crypto/random';
```

`@exortek/crypto/random` is unchanged. In `@exortek/auth`, `crypto.hex` and
the other four become `crypto.random.hex`.
