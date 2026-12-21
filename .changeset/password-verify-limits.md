---
'@exortek/password': minor
---

Verify-side cost ceilings for stored hashes are tighter and configurable. A poisoned row used to cost one login attempt up to ~80 s of bcrypt (rounds 20), ~5 s of PBKDF2 (10M iterations), ~10 s of scrypt, or 1 GiB of Argon2 memory. New defaults: bcrypt rounds ≤ 16, PBKDF2 ≤ 2M (SHA-256) / 1.5M (SHA-512), scrypt `128·N·r` ≤ 512 MiB and `p` ≤ 4, Argon2 `m` ≤ 256 MiB, `t` ≤ 6, `p` ≤ 8. Stored hashes above them now return `false` without doing the work. Pass `verify(pw, hash, { limits })` (also `constantTimeVerify` and `createHistory({ limits })`) to raise or lower any ceiling. Hashes this package mints at its own defaults and presets verify as before.
