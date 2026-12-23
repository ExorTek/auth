# @exortek/challenge

> Signed, single-use challenge tokens for multi-step auth flows on Node.js 22+ — HMAC-SHA256, opt-in single-use enforcement, opt-in IP binding, zero non-`@exortek/*` runtime dependencies. Built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/challenge.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/challenge)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/challenge.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/challenge)](https://packagephobia.com/result?p=@exortek/challenge)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/challenge.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

📖 **Docs:** [**auth.memet.dev/challenge**](https://auth.memet.dev/challenge)

## Why

A challenge is a small, HMAC-signed envelope that carries flow context — **who** is being challenged, **how** they proved themselves so far, **which step** of the flow they've cleared — from one HTTP request to the next without a server-side session record. It fills the awkward middle between an OTP code (single value, no context) and a JWT (heavier, meant for actual auth material).

Typical shape of a multi-step flow:

1. User posts password → server verifies → server issues a **challenge** with `method: 'password'`, `step: 'pw_verified'`, `nextStep: 'mfa'`.
2. Browser follows a redirect / opens an MFA prompt.
3. User submits a TOTP code + the challenge token.
4. Server verifies TOTP, then verifies the challenge (`expectedMethod: 'password'`, `expectedStep: 'pw_verified'`) — only *then* issues the real session.

The token is **stateless by default**. Single-use enforcement and IP binding are opt-in.

## Install

```bash
npm i @exortek/challenge
# or
yarn add @exortek/challenge
```

Node.js 22.10 or newer.

## Quick start

```js
import { createChallenge, verifyChallenge } from '@exortek/challenge';
import { memoryStore } from '@exortek/challenge/stores';

const SECRET = process.env.CHALLENGE_SECRET; // ≥ 32 UTF-8 bytes
const store = memoryStore(); // redisStore(client) when several workers verify

// After password succeeds — issue a single-use challenge
const token = await createChallenge({
  secret: SECRET,
  userId: 'usr_123',
  method: 'password',
  step: 'pw_verified',
  nextStep: 'mfa',
  expiresIn: '5m',
  singleUse: true,
  store,
});
// Not in the URL: an HttpOnly cookie for the MFA route only
res.cookie('mfa_challenge', token, {
  httpOnly: true, secure: true, sameSite: 'lax', path: '/mfa', maxAge: 5 * 60 * 1000,
});
res.redirect('/mfa');

// On /mfa POST — verify and spend the challenge (cookie-parser fills req.cookies)
const check = await verifyChallenge(req.cookies.mfa_challenge, {
  secret: SECRET,
  consume: true, // a second submit of the same token fails with 'replay'
  store,
  expectedMethod: 'password',
  expectedStep: 'pw_verified',
});
if (!check.valid) {
  console.warn('challenge rejected:', check.reason);
  return res.status(401).json({ error: 'challenge_invalid' });
}
// check.payload.userId is your pending user: verify the OTP for it next
```

The verify spends the token, so a wrong OTP sends the user back to the password step. To allow retries, mint without `singleUse`, verify without `consume` to read the pending user, and verify again with `consume: true` once the OTP is right: only one request can spend it.

Always pass `expectedStep` (and `expectedMethod`) when you verify. A verifier that omits it accepts a token minted for any step of the flow, so a token from an earlier step could be presented to a later one.

## Token format

```
<prefix>.<base64url(JSON payload)>.<base64url(HMAC-SHA256 tag)>
```

The default prefix is `chall_v2`, exported as `DEFAULT_PREFIX`. It's deliberately **not** a JWT: the versioned prefix lets a caller cheaply refuse a non-challenge token before ever running the HMAC. HMAC covers `<prefix>.<b64u payload>` — any change to prefix or payload invalidates the signature.

The tag is keyed with a sub-key derived from your secret, `HMAC-SHA256(secret, 'exortek/challenge/v2/sig')`, never with the secret itself, so a secret shared with another token family cannot make that family's tokens verify as challenges. Tokens in the older `chall_v1` format, signed with the raw secret, still verify until they expire (also with a custom `prefix`); they are never issued anymore. That raw-secret path is removed in the next major release.

The payload is **signed, not encrypted**: anyone holding the token can base64url-decode it and read `userId`, `ip`, `ua` and `metadata`. Keep the token out of URLs, where it ends up in the browser history, access logs and `Referer` headers: carry it in an `HttpOnly` cookie or a hidden form field, and do not put anything in `metadata` that the holder should not see.

You can override the prefix at both `createChallenge` and `verifyChallenge` — e.g. `prefix: 'server_challenge'` or `prefix: 'myapp_v1'` — to brand the wire format for your service. The value must match `/^[A-Za-z0-9_-]{1,32}$/` (no `.` since it's the delimiter), and the same prefix must be used on both sides or verification returns `reason: 'malformed'`.

## API

### `createChallenge(options)`

```ts
createChallenge({
  secret:      string | Buffer | Uint8Array | Array, // ≥ 32 bytes each; list = newest first
  expiresIn:   string | number,                 // '5m' / '15m' / 300000

  // Claims (all optional)
  userId?:     string,
  method?:     'totp' | 'hotp' | 'email_otp' | 'sms_otp' | 'backup_code'
             | 'passkey' | 'magic_link' | 'password' | 'webauthn'
             | 'oauth' | 'oidc' | string,
  step?:       string,
  nextStep?:   string,
  ua?:         string,                          // checked only with verifyChallenge's expectedUa
  metadata?:   Record<string, unknown>,

  // Security options
  singleUse?:  boolean,                         // requires `store`
  store?:      IncrStore,
  ipBinding?:  boolean,                         // requires `ip`
  ip?:         string,

  // Wire format
  prefix?:     string,                          // default 'chall_v2'; /^[A-Za-z0-9_-]{1,32}$/

  // Testing
  now?:        number,                          // override Date.now()
}): Promise<string>
```

Returns the compact token string. Throws `ChallengeError` with `ErrorCode.INVALID_ARGUMENT` on bad options (including an empty `userId`, `method`, `step` or `nextStep`), `ErrorCode.INVALID_SECRET` when a secret is under 32 bytes, or `ErrorCode.INVALID_PREFIX` when `prefix` is badly shaped. The Redis store rejects with `ErrorCode.STORE_ERROR` when a command fails; `verifyChallenge` reports that as `store_unavailable`.

### `verifyChallenge(token, options)`

```ts
verifyChallenge(token, {
  secret:            string | Buffer | Uint8Array | Array, // any listed secret verifies
  consume?:          boolean,                    // this verify spends the token; requires `store`
  store?:            IncrStore,

  expectedUserId?:   string,
  expectedMethod?:   string,
  expectedStep?:     string,
  expectedNextStep?: string,
  expectedUa?:       string,                     // the token's `ua` must equal it
  ip?:               string,                     // required if token was IP-bound

  prefix?:           string,                     // must match the value passed to createChallenge; default 'chall_v2'

  now?:              number,
}): Promise<
  | { valid: true, payload: ChallengePayload }
  | { valid: false, reason:
      'malformed' | 'bad_signature' | 'expired' | 'not_yet_valid'
      | 'user_mismatch' | 'method_mismatch' | 'step_mismatch'
      | 'next_step_mismatch' | 'ua_mismatch' | 'ip_mismatch' | 'ip_missing'
      | 'replay' | 'consume_required' | 'store_full' | 'store_unavailable'
    }
>
```

Never throws on user-input problems — a wrong or stale token is a normal auth outcome, not an error. Only throws `ChallengeError` on programmer bugs (bad options, wrong secret shape).

The 60-second clock-skew tolerance on `iat` covers ordinary NTP drift — verify only rejects tokens whose `iat` is clearly future-dated.

## Secret rotation

`secret` also takes a list, newest first. `createChallenge` signs with the first entry; `verifyChallenge` accepts a token signed with any entry.

```js
const SECRETS = [process.env.CHALLENGE_SECRET, process.env.CHALLENGE_SECRET_PREVIOUS].filter(Boolean);

const token = await createChallenge({ secret: SECRETS, expiresIn: '5m' });
const res = await verifyChallenge(token, { secret: SECRETS });
```

To rotate:

1. Deploy `[old, new]` everywhere, so every instance can verify the new secret.
2. Deploy `[new, old]`, so new tokens are signed with the new secret.
3. After the longest `expiresIn` has passed, drop `old`.

A single instance can go straight to step 2. Tokens signed with a removed secret fail with `reason: 'bad_signature'`, so removing a leaked secret at once rejects every token it signed.

Every entry must be at least 32 bytes, and an empty list is refused. Single-use enforcement is keyed on the token's `jti`, so a consumed token stays consumed across a rotation.

## Single-use enforcement

By default, a valid token can be replayed inside its expiry window. `consume: true` at verify time means "this verify spends the token": the token's `jti` is marked in the store, and every later verify with `consume: true` fails with `reason: 'replay'`. That holds for every token, so the verifying side enforces single use on its own. Pass `singleUse: true` at create time as well — with the *same* store on both sides — to make `consume` mandatory for that token:

```js
import { memoryStore } from '@exortek/challenge/stores';

const store = memoryStore(); // or redisStore(client) for multi-worker
const token = await createChallenge({
  secret: SECRET,
  expiresIn: '5m',
  singleUse: true,
  store,
});

const first = await verifyChallenge(token, {
  secret: SECRET, consume: true, store,
}); // { valid: true, payload: {...} }

const second = await verifyChallenge(token, {
  secret: SECRET, consume: true, store,
}); // { valid: false, reason: 'replay' }
```

A single-use token verified **without** `consume: true` fails with `reason: 'consume_required'` — its single-use guarantee lives in the store, so verifying it any other way would let it replay.

The store is any object exposing `incr(key, ttlMs) → Promise<{ count }>`, where `count` is a positive integer: 1 on the first call for a key, then 2, 3, …. `@exortek/security`'s rate-limit stores fit exactly — reuse yours if you already have one. A reply in any other shape (a bare number, a `[count, ttl]` pair, `{ count: 0 }`) fails the verify with `reason: 'store_unavailable'`; do not pass a raw Redis client as the store.

## IP binding

Bind the token to the origin IP so a stolen token from a different network refuses to verify:

```js
const token = await createChallenge({
  secret: SECRET,
  expiresIn: '5m',
  ipBinding: true,
  ip: req.ip,
});

const res = await verifyChallenge(token, {
  secret: SECRET,
  ip: req.ip,
}); // rejects with reason: 'ip_mismatch' from any other IP
```

Both addresses are compared in canonical form: `::1` equals `0:0:0:0:0:0:0:1`, hex case does not matter, a zone id is dropped, and `::ffff:192.0.2.7` from a dual-stack listener equals `192.0.2.7`. A value that is not an IP address is compared as given.

Consider the trust boundary: mobile users on cellular networks change IPs frequently. Use for high-value flows (admin escalation, payment confirmation), not routine login.

## Stores

`@exortek/challenge/stores` ships two thin implementations:

- **`memoryStore(options?)`** — in-process Map (`maxKeys`, default 10,000) with a background TTL sweep (`sweepMs`, default 60,000). It never evicts a live marker, because that would reopen the token's replay window. Once `maxKeys` markers are live, a new one is refused and `verifyChallenge` returns `reason: 'store_full'`; markers already stored keep working. Size `maxKeys` for peak ceremonies per second × token TTL, rate-limit the endpoints that mint and consume tokens (for example with `@exortek/security`), and use Redis in production. Not cluster-safe: multi-worker deploys will double-consume. Fine for dev, single-node deploys, sticky sessions behind an LB, tests.
- **`redisStore(client, options?)`** — one Lua round-trip per verify (`INCR` + conditional `PEXPIRE`). Takes an `ioredis` (5, 6) or `node-redis` (4.6, 5, 6) client on Redis 6.2 or later. `options.keyPrefix` defaults to `'chall:'`.
- **`customStore(impl)`** — wrap your own `incr(key, ttlMs)` implementation. Validates it's a function at construction time and wraps a sync return value in a Promise.

Both expose `incr(key, ttlMs)` and nothing else — the surface is intentionally tiny.

## Errors

```js
import { ChallengeError, ErrorCode } from '@exortek/challenge';

try {
  await createChallenge({ /* … */ });
} catch (err) {
  if (err instanceof ChallengeError) {
    if (err.code === ErrorCode.INVALID_SECRET) {
      // e.g. secret < 32 bytes
    }
    if (err.code === ErrorCode.INVALID_PREFIX) {
      // `prefix` does not match /^[A-Za-z0-9_-]{1,32}$/
    }
    if (err.code === ErrorCode.INVALID_ARGUMENT) {
      // programmer bug — bad options shape
    }
  }
}
```

| Code | Raised when |
| --- | --- |
| `INVALID_ARGUMENT` | Bad options shape, a secret of the wrong type, or an empty secret list. |
| `INVALID_SECRET` | A secret is under 32 bytes. |
| `INVALID_PREFIX` | The `prefix` option does not match `/^[A-Za-z0-9_-]{1,32}$/`. |
| `STORE_ERROR` | A Redis store command failed. |

Branch on `err.code`, never on the message. Expected verify failures return a `reason` in the result object rather than throw.

## When to reach for something else

- **You need a full session with rotation, revocation, sudo mode.** Use `@exortek/session`.
- **You need an interoperable, third-party-verifiable token.** Use `@exortek/jwt`.
- **You just need a rate-limit key.** Use `@exortek/security`'s rate-limit — `challenge` is about carrying auth flow state, not counting requests.

## Highlights

- Stateless by default — HMAC-signed envelope, no server-side session record required.
- Versioned wire prefix (`chall_v2`) lets callers cheaply reject the wrong token shape before running the HMAC; the tag is keyed with a sub-key of the secret.
- Opt-in single-use enforcement (`consume`, made mandatory per token with `singleUse`), IP binding and user-agent binding (`expectedUa`).
- Secret rotation with a newest-first `secret` list.
- Memory + Redis stores for replay tracking, zero non-`@exortek/*` runtime dependencies.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
