---
"@exortek/opaque": major
---

Bound and check the inputs of token creation and lookup, and report `exp` / `iat` from introspection.

**Breaking changes**

- **Breaking:** `now` in `create` and `verify` must be a finite number of milliseconds when given, else `INVALID_ARGUMENT`. A `NaN`, `null` or string `now` used to be accepted and disabled the expiry check (`exp <= NaN` is never true; a string concatenated into `_exp`).
- **Breaking:** `hashAlgo` must be `'sha256'`, `'sha384'` or `'sha512'` in `create`, `verify`, `revoke` and both handlers (checked when the handler is built), else `INVALID_ARGUMENT`. md5 and sha1 used to be accepted.
- **Breaking:** `generate` refuses `bytes` above 128 and an alphanumeric `length` above 256 with `INVALID_ARGUMENT`; a huge value used to fail with a raw `ERR_STRING_TOO_LONG`. `create` refuses a token longer than 512 characters (a long `prefix`, `version` or `type`).
- **Breaking:** `create` reserves the metadata key `_iat` as it already reserved `_exp`.
- **Behaviour change:** `verify` treats a record whose `_exp` is present but not a finite number (`null`, a string) as expired (`not_found`).
- **Behaviour change:** `verify` answers `not_found` and `revoke` answers `false` for a token longer than 512 characters, without hashing it or calling the store.
- **Behaviour change:** `create` stores the issue time in `_iat`, and the introspection reply of an active token adds `exp` and `iat` (seconds since epoch, RFC 7662 §2.2) from the record. They take precedence over metadata keys of the same name. Records written by an earlier version report `exp` only.
