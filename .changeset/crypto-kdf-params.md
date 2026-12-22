---
'@exortek/crypto': major
'@exortek/auth': major
---

PBKDF2 and scrypt parameters now come from one table shared with
`@exortek/password`.

`pbkdf2(pw, { salt, digest: 'sha384' })` without explicit `iterations` now runs
600,000 iterations instead of 250,000 and derives a different key. Keys derived
before used 250,000; pass `iterations: 250_000` to reproduce them. Other
digests, and `encryptWithPassphrase` / `decryptWithPassphrase`, are unchanged.

`scrypt`:

- A non-power-of-two `N` now fails with an error that says so.
- `maxmem` defaults to `128 * N * r` + 16 MiB instead of Node's 32 MiB, so
  larger `N` values work without it. Set `maxmem` if you need to cap memory.
