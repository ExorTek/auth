---
"@exortek/password": major
---

Bound the work password hashing does under load, refuse weak and mistyped configuration instead of ignoring it, and make `policy()` reject common passwords by default.

**Breaking changes**

- **Breaking:** every `hash`, `verify`, `constantTimeVerify` and `createHistory().isReused` call runs its backend through a concurrency limiter. The default, shared by the process, runs at most `max(1, UV_THREADPOOL_SIZE − 1)` scrypt / PBKDF2 / argon2 calls and one bcryptjs call at once, with 256 callers waiting per backend; past that the call rejects with `QUEUE_FULL` (503) instead of resolving. Pass `limiter` (for example `createLimiter()`) to set your own numbers, or `limiter: false` to run unlimited as before. A `limiter` that is neither a function nor `false` throws `INVALID_ARGUMENT`. Without it, a login burst took every libuv thread (and 128 MiB per default scrypt call), or stalled the event loop with bcryptjs.
- **Breaking:** `hash()` refuses parameters below a floor with `INVALID_ARGUMENT` naming it: PBKDF2 under 100,000 (SHA-256) / 50,000 (SHA-512) iterations, scrypt `N` under 2^14 or `128·N·r` under 16 MiB, argon2 `memoryCost` under 7168 KiB, bcrypt under 10 rounds, a salt under 16 bytes. `allowWeakParams: true` mints anyway, for tests and known-answer vectors. Verify has no floors.
- **Breaking:** `policy()` rejects common passwords by default with a new `common-password` violation: entries of the bundled list (also through l33t spellings and with a trailing year, digits or symbols) and passwords made almost entirely of repeated, sequential or keyboard-walk characters. `rejectCommon: false` turns it off.
- **Breaking:** `policy()` validates its rules before the password. A non-integer or out-of-range `minLength` / `maxLength` / `requireMinScore`, a non-boolean `rejectCommon`, a non-array or unknown `requireClasses`, a non-array `denyList` / `userInfo`, or an entry that is not a string of at least 3 characters throws `INVALID_ARGUMENT` instead of turning the rule off. `null` / `undefined` `userInfo` entries are skipped.
- **Breaking:** an unknown bcrypt `mode` (on `bcrypt.verify`, `bcrypt.verifyDetailed`, `bcrypt.hash`) or `bcryptMode` (on `verify`, `constantTimeVerify`) throws `INVALID_ARGUMENT`, before the stored hash is looked at. It used to verify as `false`, and `hash` ignored it for short passwords.
- **Breaking:** `constantTimeVerify` validates `options.decoy` before it looks at the stored hash: anything other than a hash string this package can verify, or `{ algorithm, params }` with a supported algorithm and an object `params`, throws `INVALID_ARGUMENT` for every user. It used to throw only on the unknown-user path, which made a typo a user-enumeration oracle.
- **Behaviour change:** `constantTimeVerify` runs the decoy when the stored hash parses but is refused before the KDF (cost above the limits, malformed parameters). Those rows returned at once and could be told apart by timing.
- **Behaviour change:** the first stored hash refused for its cost emits one process warning, code `EXORTEK_PASSWORD_OVER_LIMIT`, naming the limit. `needsRehash` returns `true` for a hash above the active limits and takes `limits`.
- **Behaviour change:** `policy()` counts `minLength` in Unicode code points (six emoji no longer pass `minLength: 12`). `maxLength` stays in UTF-8 bytes.
- **Behaviour change:** `policy()` returns `{ valid: false, violations: ['too-long'] }` for input longer than `maxLength` without normalising or scoring it, and never runs the strength estimate once `too-long` is set. `strength()` returns score 0 with a new `too-long` weakness for input over 1024 characters without scanning it.
- **Behaviour change:** `userInfo` in `policy()` and `strength()` is also matched through l33t spellings (`4l1c3` contains `alice`).
- **Behaviour change:** bcrypt `mode` / `bcryptMode` accepts a list tried in order, e.g. `['prehash-v2', 'truncate']` while a table holds both imported and own hashes; `bcrypt.verifyDetailed` returns the `mode` that matched and `needsRehash: true` when it was not the first.

**Fixes**

- A `limits` member set to `undefined` (a limit read from unset configuration) removed that ceiling, so a stored `$2b$31$` hash hung the process; it now keeps the default. Inherited names such as `constructor` are rejected, and a ceiling that is not a finite number fails closed.
- bcrypt `truncate` mode cut the UTF-8 bytes at 72 and decoded them, turning a character split at the boundary into U+FFFD; foreign hashes of such passwords never verified. The whole input now goes to bcryptjs, which truncates itself.
- `strength()` and `policy()` no longer spend event-loop time proportional to an oversized input (about 240 ms for 1 MB).
- A HIBP response line that matches the password's suffix but carries a count that is not plain digits is treated as pwned (`count: 1`) instead of being read leniently or as not pwned.
- A stored hash is parsed once per `verify` / `constantTimeVerify` call instead of up to three times; the optional-peer loader is shared by argon2 and bcrypt.
