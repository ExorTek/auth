# @exortek/otp

> Zero-dependency TOTP + HOTP for Node.js 22+ — built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/otp.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/otp)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/otp.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/otp)](https://packagephobia.com/result?p=@exortek/otp)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![zero-deps](https://img.shields.io/badge/dependencies-0-brightgreen)](./package.json)
[![license](https://img.shields.io/npm/l/@exortek/otp.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

RFC 4226 HOTP and RFC 6238 TOTP with secure defaults, tunable window / algorithm / digits, opt-in **replay defense** via
any store exposing an atomic `incr(key, ttlMs)`, unambiguous **backup codes**, and Google-Authenticator-compatible
**provisioning URIs** for QR enrollment. No runtime dependencies — pure `node:crypto`.

📖 **Docs:** [**auth.memet.dev/otp**](https://auth.memet.dev/otp)

## Why

Every auth flow that adds 2FA rewrites the same ~200 lines of code, and most of them get one of these wrong:

- **Timing-safe compare.** `code === candidate` leaks the first matching character. `crypto.timingSafeEqual` fixes it —
  if you remember to use it.
- **Skew tolerance.** A user's phone drifts, the code changes while they're typing. If you don't accept the previous /
  next period, you reject valid users.
- **Replay defense.** A one-time code should be one-time. Without a server-side "seen" cache, an attacker who reads a
  valid code from a phishing page or a proxy log can use it inside the skew window.
- **Backup codes.** Random `Math.random()` codes with `O/0/1/I` glyphs that users can't tell apart on a printout. Or
  worse, storing them in plain text.
- **QR provisioning URI.** The `otpauth://` grammar is subtle — miss a URL-encode and half your users can't scan.

`@exortek/otp` ships every one of these correctly, and defaults to the values Google Authenticator + Authy + 1Password
all agree on.

## Install

```bash
npm  install @exortek/otp
yarn add     @exortek/otp
pnpm add     @exortek/otp
```

Requires **Node.js 22.10 or newer**. Zero runtime dependencies.

## Quick start

```js
import { generateSecret, provisioningUri, totp, verifyTotpDetailed, backupCodes } from '@exortek/otp';

// 1. Enrollment — mint a secret and turn it into a QR
const secret = generateSecret(); // base32, 20 bytes
const uri = provisioningUri({
  label: 'alice@example.com',
  issuer: 'MyApp',
  secret,
});
// Save `secret` to your users table. Render `uri` as a QR code
// (use any QR library — `qrcode` on npm is fine).

// 2. Backup codes — hand these to the user, hash before storing
const codes = backupCodes(10); // ['A3F49-K2MWD', 'X7QP5-NB2RT', …]

// 3. Login — verify the 6-digit code, single-use: persist the matched step
const res = await verifyTotpDetailed(userInput, secret, { afterCounter: user.lastTotpStep });
if (!res.valid) return reply.status(401).end('invalid code');
await db.users.update(user.id, { lastTotpStep: res.counter });
```

A few lines and you have working 2FA that rejects a reused code. Without `afterCounter` or `replay`, a code stays valid
for its whole skew window; see [replay defense](#replay-defense).

## API

### `generateSecret(options?)`

Exported from the package root only, like `decodeSecret`; there is no `./secret` subpath.

```ts
generateSecret({
  bytes?:    number,               // default 20  (16..128)
  encoding?: 'base32'              // default — no padding
           | 'base32padded'
           | 'hex'
           | 'raw',               // returns a Buffer
}): string | Buffer
```

Cryptographically random. Default matches Google Authenticator's enrollment convention: 20 bytes, base32, no padding.
`encoding: 'raw'` returns the key bytes as a `Buffer`, which `totp` / `hotp` accept as is.

`decodeSecret(secret, { encoding?, minBytes? })` turns a stored or pasted secret into its key bytes (a `Buffer`), and
throws `INVALID_SECRET` when it is malformed or shorter than `minBytes` (default 10).

### `totp(secret, options?)`

```ts
totp(secret, {
  digits?:    6 | 7 | 8 | 9 | 10,           // default 6 — see compat table
  algorithm?: 'SHA1' | 'SHA224' | 'SHA256'  // default SHA1 — see compat table
           | 'SHA384' | 'SHA512',
  period?:    number,                       // seconds, default 30
  timestamp?: number,                       // ms since epoch — testing only
  t0?:        number,                       // RFC 6238 epoch offset (default 0)
  encoding?:  'base32' | 'hex',             // how to read a string secret
  minSecretBytes?: number,                  // default 10
}): string
```

Current TOTP for the given secret. Accepts base32 strings, hex, `Buffer`, or `Uint8Array`. A string is read as base32
first, then hex; pass `encoding: 'hex'` for hex-stored secrets, since a hex string made only of `a-f` and `2-7` is also
valid base32. A secret shorter than `minSecretBytes` once decoded throws `INVALID_SECRET`. Both options apply to `hotp`,
`verifyHotp`, `resynchronize`, `verifyTotp` and `verifyTotpDetailed` too.

### `verifyTotp(code, secret, options?)`

```ts
verifyTotp(code, secret, {
  digits?:    6 | 7 | 8 | 9 | 10,
  algorithm?: 'SHA1' | 'SHA224' | 'SHA256' | 'SHA384' | 'SHA512',
  period?:    number,
  window?:    number,              // default 1  (±30s slop)
  timestamp?: number,
  t0?:        number,
  encoding?:  'base32' | 'hex',
  minSecretBytes?: number,         // default 10
  replay?: { store, key: string }, // opt-in — see below
  afterCounter?: number,           // opt-in — reject steps <= this (stateless)
}): Promise<boolean>
```

`verifyTotpDetailed(code, secret, options?)` takes the same options and returns `{ valid: true, counter, delta }` or
`{ valid: false }`. Store `counter` and pass it back as `afterCounter` for single-use codes without a shared store.
`replay.key` must be a non-empty string and `replay.store` needs an `incr` function, otherwise `INVALID_ARGUMENT`.
`incr` must resolve to `{ count }` with a positive integer count; any other reply (a bare number, a `[count, ttl]` pair,
the answer of a raw Redis client passed as the store) throws `INVALID_ARGUMENT` instead of passing silently.
`timestamp` (in `totp`, `verifyTotp` and `remainingSeconds`) must be a finite number of ms in `[0, 2^53 - 1]`; a string
or a negative or non-finite value throws `INVALID_ARGUMENT`.

Returns `true` on match, `false` on any failure. **Never throws** on user-input problems — a wrong code is a normal auth
outcome, not an error.

> **Codes are replayable within the skew window unless you opt in.** Without `afterCounter` or `replay`, a valid code
> stays accepted for the entire acceptance window (~90s at `window: 1`, `period: 30`) and can be submitted repeatedly
> inside that window — sniffed/phished/shoulder-surfed codes are not single-use by default. Pass the stored step as
> `afterCounter` (see the quick start) or wire `options.replay` (see [Replay defense](#replay-defense) below) for any
> flow where a compromised code shouldn't be reusable.

### `remainingSeconds(period?, timestamp?, t0?)`

Seconds until the current TOTP code rolls over. Handy for the countdown ring most 2FA screens show. Pass the same `t0`
you use with `totp` so the countdown lines up.

### `hotp(secret, counter, options?)` / `verifyHotp(code, secret, counter, options?)`

Counter-based cousin. `verifyHotp` returns the **matched counter** (so you can advance your stored value) or `null` on
no match. Only looks _forward_ — used counters can never replay.

### `provisioningUri(options)`

```ts
provisioningUri({
  label:      string,              // usually the user's email
  secret:     string,              // base32
  issuer?:    string,              // your app name
  type?:      'totp' | 'hotp',     // default 'totp'
  digits?:    6 | 7 | 8 | 9 | 10,  // see compat table below
  period?:    number,              // TOTP only
  counter?:   number,              // HOTP — required
  algorithm?: 'SHA1' | 'SHA256' | 'SHA512',
}): string
```

Emits the `otpauth://` URI Google Authenticator, Authy, 1Password, Bitwarden, Yubico Authenticator, and Aegis all
understand. Parameters left at their defaults are omitted for maximum scanner compatibility.

### `backupCodes(n?, options?)`

```ts
backupCodes(n = 10, {
  length?:   number,               // default 10 chars per code
  groups?:   number,               // default 2 — 'ABCDE-FGHJK' style
  alphabet?: string,               // default: 30 chars, no 0/O/1/I/L/U
}): string[]
```

Unbiased CSPRNG draw from an unambiguous alphabet. Never store them in plaintext: `hashBackupCodes(codes, secret)`
(HMAC-SHA256, server secret of at least 32 bytes) produces what to persist, `verifyHashedBackupCode(candidate, hashes,
secret)` finds a match, and `consumeBackupCode(candidate, { store, key, secret })` spends one atomically through
`store.remove(key, hash)` (a SQL `DELETE` or Redis `SREM`), so concurrent uses of one code succeed once. `remove`
resolves a boolean or the number of deleted entries (`SREM` resolves `1` / `0`, a SQL `DELETE` a row count); any other
reply throws `INVALID_ARGUMENT`. `key` is a non-empty string (`String(userId)` for a numeric id).
`enroll({ backupCodeSecret })` returns the hashes. The `short`, `numeric` and `hex` presets are guessable online
without a rate limit; always rate-limit verification. `backupPresets.strong` (24 characters, about 117.8 bits) is the
preset whose codes OWASP ASVS 5.0 V6.5.2 and NIST SP 800-63B-4 §3.1.2.2 let you store as a keyed HMAC; below 112 bits
they ask for a salted password hash. This package does not touch persistence.

### `normalizeBackupCode(input) / compareBackupCode(candidate, stored)`

Case-insensitive, whitespace / dash-tolerant, timing-safe verify for codes the user typed. Length mismatch does not
short-circuit. `normalizeBackupCode` strips whitespace and `-`, upper-cases, and (default) maps `O` to `0` and `I` / `L`
to `1`; pass `{ crockford: false }` to skip that mapping for a custom alphabet that uses `O`, `I` or `L`.

### Errors

Every recoverable failure throws `OtpError` with a stable `code`. Branch on `code`, not on the message.

```js
import { OtpError, ErrorCode } from '@exortek/otp'

try {
  totp(malformedSecret)
} catch (err) {
  if (err instanceof OtpError && err.code === ErrorCode.INVALID_SECRET) { /* … */ }
}
```

Codes: `INVALID_ARGUMENT`, `INVALID_SECRET`, `UNSUPPORTED_ALGORITHM`.

## Authenticator app compatibility

If you're rendering a QR at enrollment, the values below reach every mainstream 2FA app. Deviate from them only when you
control the client.

**Universal safe defaults:**

- Algorithm: **SHA-1**
- Digits: **6**
- Period: **30 seconds**

**What each app accepts** (as of 2026). The Google Authenticator row follows Google's
[Key URI Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) page, which says its apps ignore
`algorithm` and `period`. Check your app's own documentation before you deviate from the defaults:

| App                     | Algorithms              | Digits  | Period       |
| ----------------------- | ----------------------- | ------- | ------------ |
| Google Authenticator    | SHA-1 only              | 6 only  | 30 s only    |
| Microsoft Authenticator | SHA-1 only              | 6 only  | 30 s only    |
| Twilio Authy            | SHA-1, SHA-256          | 6, 7    | 10 or 30 s   |
| Aegis (Android)         | SHA-1, SHA-256, SHA-512 | 6, 7, 8 | 10 s – 60 s+ |
| 2FAS (iOS/Android)      | SHA-1, SHA-256, SHA-512 | 6, 7, 8 | flexible     |
| 1Password / Bitwarden   | SHA-1, SHA-256, SHA-512 | 6–10    | flexible     |
| FreeOTP (RedHat)        | SHA-1, SHA-256, SHA-512 | 6, 7, 8 | flexible     |
| Yubico Authenticator    | SHA-1, SHA-256, SHA-512 | 6, 8    | 30 or 60 s   |

**Notes:**

- `provisioningUri` will **refuse** to emit `SHA-224` / `SHA-384` — those work in the raw `hotp` / `totp` functions for
  server-server flows but are not in Google's Key URI Format spec and no Authenticator app parses them.
- `provisioningUri` throws `INVALID_ARGUMENT` for a `:` in `label` or `issuer` (the Key URI Format splits `Issuer:Account` on
  it, so an account name like `Google:victim` would pose as another issuer), a `secret` that is not base32, `digits`
  outside 6-10, `period` outside 1-3600 and a negative `counter`. Spaces in `issuer` are encoded as `%20`.
- `digits > 8` is accepted programmatically (up to 10) because Bitwarden and 1Password support it, but Google /
  Microsoft users won't be able to enroll.

## Replay defense

TOTP within its skew window is technically reusable — a code accepted at `T-1` still verifies at `T` and `T+1`.
Attackers who read a valid code from a phishing page have up to 90 seconds to use it.

The `replay` option makes verify **single-use per counter per key**:

```js
import { verifyTotp } from '@exortek/otp';
// Any store exposing an atomic `incr(key, ttlMs)` — the @exortek/security
// stores (memory / Redis / custom) all fit. `incr` is used as a
// compare-and-set so two concurrent requests with the same code can't both pass.
import { rateLimit } from '@exortek/security';

const store = rateLimit.stores.memory();
// or rateLimit.stores.redis(client) for multi-worker deployments

async function verify(userId, code, secret) {
  return verifyTotp(code, secret, {
    window: 1,
    replay: { store, key: `user:${userId}` },
  });
}
```

Internally: on a successful verify, the matched counter is written to the store with a TTL that covers the remaining
acceptance window. The store must answer `incr` with `{ count }`: `1` for the first use, a higher count after that. Any
other reply throws `INVALID_ARGUMENT`, so do not pass a raw Redis client as the store. Subsequent verifies inside that window with the same code will fail silently — the caller sees a
boolean `false`, no separate reason.

**Redis for cluster deployments.** For high-security flows across multiple workers / regions, back the replay store with
Redis so a code accepted on one worker can't be replayed on another.

## Rate limiting

TOTP with a 6-digit code and `window: 1` gives an attacker a 3/1,000,000 chance per guess. Multiply by allowed retries
and you'll want a throttle in front:

```js
import { verifyTotp } from '@exortek/otp';
import { rateLimit } from '@exortek/security';

// Two stores: the limiter's own counter store, and the replay-guard store verifyTotp uses.
// rateLimit.sliding() returns { namespace, check } and has no .store, so keep your own reference.
const replayStore = rateLimit.stores.memory(); // Redis when you run more than one process
const throttle = rateLimit.sliding({
  requests: 5,
  window: '10m',
  store: rateLimit.stores.memory(),
});

async function verify(userId, code, secret) {
  const rl = await throttle.check({ key: `otp:${userId}` });
  if (!rl.allowed) throw new Error(`retry in ${rl.retryAfter}s`);
  return verifyTotp(code, secret, {
    window: 1,
    replay: { store: replayStore, key: `user:${userId}` },
  });
}
```

## Highlights

- **Correct RFC test vectors.** Passes RFC 4226 Appendix D + RFC 6238 Appendix B for SHA-1, SHA-256, and SHA-512.
- **Timing-safe compare everywhere.** `verifyTotp` / `verifyHotp` / `compareBackupCode` all use `crypto.timingSafeEqual`
  on equal-length Buffers.
- **Secure defaults.** SHA-1 + 6 digits + 30s period + window: 1 — the only combination every mainstream Authenticator
  app understands. Everything else opt-in.
- **Unambiguous backup codes.** Crockford Base32 without `0` and `1` (30 characters, no 0/O/1/I/L/U), so no look-alike glyph is ever printed. Codes issued earlier with `0` or `1` still verify, and a typed `O`, `I` or `L` reads as `0`, `1`, `1`.
- **Enrollment paste-friendly.** `decodeSecret` accepts spaces, mixed case, hex, and Buffer — matches how users copy
  from any 2FA app. It refuses keys under 10 bytes (`minSecretBytes` on `hotp` / `totp` / `verify*` / `resynchronize`
  raises the floor; use 16 for new setups) and non-canonical base32 such as `MZXW6YTBP` for `MZXW6YTB`.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek.
