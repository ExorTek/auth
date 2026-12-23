---
"@exortek/jws": patch
"@exortek/jwe": patch
"@exortek/paseto": patch
"@exortek/jwt": patch
"@exortek/jwks": patch
"@exortek/jwk": patch
---

README corrections, no code change:

- jws: resolver samples throw `KEY_NOT_FOUND` on a miss (a resolver that returns `undefined` fails with `INVALID_KEY`), `{ kid, key }` key-array entries are shown, and ECDSA's raw R‖S format cites RFC 7518 §3.4.
- jwe: the durations note no longer sits inside the quick-start code fence, the error list includes `INVALID_ARGUMENT`, and the Node.js floor reads 22.10.
- paseto: the token-pair samples reuse one access key for `create` and `rotate`, the `complete: true` footer sample says the footer is a string, the error list includes `INVALID_KEY_PURPOSE`, and the API is described as synchronous (only `tokenPair` returns promises).
- jwt: the module table lists `verifyAccess` and the store factories, and the resolver-error sample imports and builds what it uses.
- jwks: every `staleWhileError` sample sets `maxStale`, and the `cache` option is documented.
- jwk: the quick start states the `generate('oct')` result shape; the post-quantum section no longer predicts Node.js versions.
