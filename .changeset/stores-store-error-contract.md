---
'@exortek/apikey': minor
'@exortek/magic-link': minor
'@exortek/opaque': minor
'@exortek/session': minor
---

A failing store is now reported the same way by every function, custom stores included.

**Behaviour change.** Functions that used to let the store's own error escape now throw the package error with
`code: 'STORE_ERROR'` and the original on `err.cause`. If you catch driver errors around these calls, read `err.cause`.

- `apikey`: `revokeApiKey`, `revokeAllForUser`, `listApiKeys`, `rehashApiKey`.
- `magic-link`: `createMagicLink` (rate counter and pending-link trim), `listPendingForEmail`, `revokeAllForEmail`.
- `session`: every manager call that reaches the store. `sessions.store` still returns your object.
- `opaque`: `create` and `revoke` throw `STORE_ERROR`, or the new `STORE_FULL` (503) when the store is at capacity.
  `verify` no longer rejects: it resolves `{ valid: false, reason: 'store_unavailable' }`. The introspection handler
  passes the `OpaqueError` to `onError`.

`@exortek/opaque` `create` also rejects an `expiresIn` that does not parse or is not positive with `INVALID_ARGUMENT`;
`0` or a negative value used to mint an already expired token.
