# @exortek/magic-link

> Passwordless email-link auth for Node.js 22+ — HMAC-signed short-lived tokens, single-use enforcement, opt-in per-email rate limiting, email hashed into the payload, memory + Redis stores. Ships the token — you send the email.

[![npm](https://img.shields.io/npm/v/@exortek/magic-link.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/magic-link)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/magic-link.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/magic-link)](https://packagephobia.com/result?p=@exortek/magic-link)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/magic-link.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

📖 **Docs:** [**auth.memet.dev/magic-link**](https://auth.memet.dev/magic-link)

## Why

A passwordless sign-in flow is three moving parts:

1. **Mint** an HMAC-signed short-lived token bound to an email + a store record.
2. **Email** the token as a URL — that's your mail driver's job (Sendgrid, Resend, SES, SMTP — the choice stays yours).
3. **Verify** the token in your `/auth/verify` route: match the signature, check expiry, atomically consume so the same link cannot be replayed, hand back the email + metadata.

`@exortek/magic-link` ships steps 1 and 3. Step 2 stays entirely in your control.

## Install

```bash
npm i @exortek/magic-link
# or
yarn add @exortek/magic-link
```

Node.js 22.10 or newer.

## Token format

```
<prefix>.<base64url(JSON payload)>.<base64url(HMAC-SHA256 tag)>
```

Default prefix `mlink_v2`. Payload is intentionally minimal:

- `id`  — 128-bit random, the store lookup key.
- `iat` / `exp` — seconds since epoch.
- `eh`  — `HMAC-SHA256(emailKey, email)` when `hashEmail: true` (default).

The secret is not used directly. Two sub-keys are derived from it, so a token tag and an email hash never share a key:

```
sigKey   = HMAC-SHA256(secret, 'exortek/magic-link/v2/sig')     // token tag
emailKey = HMAC-SHA256(secret, 'exortek/magic-link/v2/email')   // eh
```

`hashEmailValue(secret, email)` returns the `eh` value of a newly issued token. Pass the address trimmed and lower-cased, as `createMagicLink` stores it.

### Upgrading from `mlink_v1`

`mlink_v1` tokens used the raw secret for both. `verifyMagicLink` still accepts them until they expire, with the default prefix or your own custom one; nothing new is issued in that format. Passing `prefix: 'mlink_v1'` is treated as the default, so new links are `mlink_v2`. No store migration is needed.

Once `maxExpiresIn` (24 h by default) has passed since the upgrade, no `mlink_v1` link is still valid: pass `acceptLegacy: false` to `verifyMagicLink` so the raw secret is never tried again. The default becomes `false` in the next major.

Older releases cannot verify `mlink_v2` links. During a rolling deploy, a link minted by an upgraded instance fails on one that has not been upgraded yet.

The email never appears in the URL — only in the store. `redirectTo` (if any) also stays in the store, so it cannot be tampered with by editing the link. `createMagicLink` accepts only a same-origin path (`/dashboard`) by default and throws `INVALID_ARGUMENT` for anything else (`https://…`, `//host`, `javascript:`, backslashes, control characters); list trusted absolute targets in `allowedRedirectOrigins: ['https://app.example']`. `baseUrl` must be `https:` (plain `http:` only for `localhost`, or with `allowInsecureBaseUrl`).

## Quick start

```js
import { createMagicLink, verifyMagicLink } from '@exortek/magic-link';
import { memoryStore } from '@exortek/magic-link/stores';

const SECRET = process.env.MAGIC_LINK_SECRET; // ≥ 32 UTF-8 bytes
const store = memoryStore();

// 1) User submits their email — mint a link
const { token, url, id } = await createMagicLink({
  secret: SECRET,
  email: 'user@example.com',
  baseUrl: 'https://myapp.com/auth/verify',
  expiresIn: '15m',
  redirectTo: '/dashboard',
  store,
});

// 2) YOUR job — send the email
await mailer.send({
  to: 'user@example.com',
  subject: 'Sign in to MyApp',
  text: `Click to sign in (expires in 15 minutes): ${url}`,
});

// 3) On the /auth/verify route
const res = await verifyMagicLink(req.query.token, {
  secret: SECRET,
  store,
});
if (!res.valid) {
  console.warn('magic link rejected:', res.reason); // not_found / consumed / expired: for your logs only
  return reply.code(401).send({ error: 'link_invalid_or_expired' });
}

// res = { valid: true, id, email, redirectTo?, metadata? }
// Issue your session cookie / JWT / whatever, then redirect:
reply.redirect(res.redirectTo ?? '/');
```

## API

### `createMagicLink(options)`

```ts
createMagicLink({
  secret:      string | Buffer | Uint8Array,   // ≥ 32 bytes
  email:       string,
  baseUrl:     string,                          // where /auth/verify lives
  expiresIn:   string | number,                 // '15m' / '1h' / ms — a bare number is MILLISECONDS
  maxExpiresIn?: string | number,               // ceiling for expiresIn, default '24h'

  redirectTo?: string,                          // same-origin path, stored in the record, not the URL
  allowedRedirectOrigins?: string[],            // exact origins an absolute redirectTo may use
  allowInsecureBaseUrl?: boolean,               // permit an http: baseUrl outside localhost
  metadata?:   Record<string, unknown>,

  hashEmail?:  boolean,                         // default true
  prefix?:     string,                          // default 'mlink_v2'

  store:       MagicLinkStore,
  maxPerEmail?: { count: number, window: string | number },
  maxPendingPerEmail?: number,   // default 5 when the store has listByEmail; Infinity turns it off

  now?:        number,                          // override Date.now() for tests
}): Promise<{ token, url, id, expiresAt, record }>
```

`url` is `baseUrl` + `?token=<token>` (or `&token=` when `baseUrl` already has a query string). Everything except the token is stored server-side.

`email` must be a plain address: control characters, `<`, `>` and `"` throw `INVALID_ARGUMENT`, so nothing that could inject a mail header or a log line reaches the store or your mailer.

At most `maxPendingPerEmail` links per email stay valid (5 by default, when the store implements `listByEmail` as the memory and Redis stores do). Minting another revokes the oldest, so a flood of requests cannot pile up valid links for one address. Pass `maxPendingPerEmail: Infinity` to keep every link.

### `verifyMagicLink(token, options)`

```ts
verifyMagicLink(token, {
  secret:         string | Buffer | Uint8Array,
  store:          MagicLinkStore,
  consume?:       boolean,                      // default true
  expectedEmail?: string,
  prefix?:        string,                       // must match create-time prefix
  acceptLegacy?:  boolean,                      // default true: also verify raw-secret mlink_v1 links
  now?:           number,
}): Promise<
  | { valid: true, id, email, redirectTo?, metadata? }
  | { valid: false, reason }
>
```

Never throws on a bad token — a wrong / stale / used link is a normal auth outcome. Failure reasons:

| Reason                    | Meaning                                                        |
| ------------------------- | -------------------------------------------------------------- |
| `malformed`               | Wrong shape, wrong length, wrong prefix.                       |
| `bad_signature`           | HMAC didn't match — wrong secret or the payload was tampered.  |
| `expired`                 | `exp` passed.                                                  |
| `not_yet_valid`           | `iat` is more than 60 s in the future (clock skew).            |
| `not_found`               | Well-shaped but the id is not in the store.                    |
| `consumed`                | Store already saw a successful consume for this id.            |
| `email_mismatch`          | `expectedEmail` differs from the payload's `eh` or the record. |
| `email_binding_mismatch`  | Payload's `eh` disagrees with the stored record's email — a poisoned row was swapped under a valid id. |
| `store_unavailable`       | `store.getById` / `store.getAndConsume` / `store.consume` threw. |

A store whose `consume` resolves to anything other than `true`/`1` (consumed now) or `false`/`0`/`null` (already consumed), or whose `getAndConsume` reply has another shape, makes `verifyMagicLink` throw `STORE_ERROR`: a driver reply such as `'OK'` is never read as success.

### Two-phase preview → confirm flow

Sometimes you want the click on the email to open a preview page, and only the second click ("Yes, sign me in") to consume. Pass `consume: false` on the first verify, then a follow-up POST with `consume: true`:

```js
// GET /auth/verify?token=... — preview
const preview = await verifyMagicLink(token, {
  secret: SECRET, store, consume: false,
});
// Render "Sign in as preview.email?" with a POST form.

// POST /auth/verify — confirm
const done = await verifyMagicLink(token, { secret: SECRET, store });
```

### Rate limiting per email

Prevent a spammer from burning your mail budget:

```js
await createMagicLink({
  secret: SECRET,
  email,
  baseUrl,
  expiresIn: '15m',
  store,
  maxPerEmail: { count: 3, window: '1h' },
});
// → throws MagicLinkError { code: 'RATE_LIMITED' } after the 3rd call
//   within an hour for that email
```

The counter lives on the same store (`store.incrRate` — memory + Redis both ship it). This is a coarse limit on the `create` side — for `/auth/verify` DoS protection, put `@exortek/security`'s rate-limit in front of the route (the token itself is 128-bit random + HMAC-gated, so brute-forcing isn't the concern).

### `listPendingForEmail(email, options)`

```ts
listPendingForEmail(email: string, {
  store: MagicLinkStore,   // must implement listByEmail
}): Promise<MagicLinkRecord[]>  // non-consumed, non-expired only
```

Handy for a "resend last email" flow.

### `revokeAllForEmail(email, options)`

```ts
revokeAllForEmail(email: string, {
  store: MagicLinkStore,   // must implement revokeByEmail
}): Promise<number>  // count of records revoked
```

Invalidates every pending (unclicked) sign-in email for that address — useful after a password reset or account termination.

### Pepper-free by design

There's no `peppers` array here (unlike `@exortek/apikey`). Magic-link tokens are single-use and short-lived — a stolen storage row is worth much less than a leaked API-key hash, and the extra rotation surface isn't worth the ergonomic cost. If you need HSM-style key rotation, keep the `secret` in a KMS and rotate it as a whole.

## Sending the email

The package produces `url`. How it reaches the user is up to you.

### Resend

```js
import { Resend } from 'resend';
const resend = new Resend(process.env.RESEND_API_KEY);

await resend.emails.send({
  from: 'MyApp <auth@myapp.com>',
  to: email,
  subject: 'Sign in to MyApp',
  html: `<p>Click to sign in (expires in 15 minutes):</p>
         <p><a href="${url}">Sign in</a></p>`,
});
```

### Sendgrid

```js
import sgMail from '@sendgrid/mail';
sgMail.setApiKey(process.env.SENDGRID_API_KEY);

await sgMail.send({
  to: email,
  from: 'auth@myapp.com',
  subject: 'Sign in to MyApp',
  html: `<a href="${url}">Sign in</a>`,
});
```

### Nodemailer (SMTP)

```js
import nodemailer from 'nodemailer';
const transporter = nodemailer.createTransport({ /* your SMTP */ });

await transporter.sendMail({
  from: 'auth@myapp.com',
  to: email,
  subject: 'Sign in to MyApp',
  html: `<a href="${url}">Sign in</a>`,
});
```

Whatever driver you pick, make the link clickable — plain-text URLs sometimes get mangled by mail clients that insert soft line breaks.

## Stores

`@exortek/magic-link/stores` ships two implementations. Any object matching the `MagicLinkStore` interface works — bring your own if you already have an appropriate table in your DB.

- **`memoryStore()`** — in-process Map with `structuredClone` semantics (deep-copy on read + write so caller mutation cannot escape). Reverse index by email + a per-email rate counter. Never evicts a pending link: when `maxRecords` is full of pending links, `createMagicLink` throws `STORE_FULL`. `maxRateKeys` (default: `maxRecords`) bounds the rate counters; when it is full, the least used counter under its cap goes first. Under key pressure the per-email cap is best effort: enough filler addresses can still push a counter out. Not cluster-safe.
- **`redisStore(client, { keyPrefix? })`** — JSON blob per id + SADD-set per email + Lua CAS `consume` + Lua INCR-with-PEXPIRE `incrRate`. `put` is one script, a consuming verify one script (`getAndConsume`), `revokeByEmail` two `SMEMBERS` and one script. `keyPrefix` defaults to `'mlink:'`. Takes an `ioredis` (5, 6) or `node-redis` (4.6, 5, 6) client on Redis 6.2 or later; any other client is refused. On a Redis Cluster client (ioredis `Cluster`, node-redis `createCluster`) `put` writes the record and its index with separate commands and `revokeByEmail` runs one single-key script per link; consume stays one script.
- **`customStore(impl)`** — wrap your own DB-backed implementation. Validates `put`/`getById`/`consume` exist at construction time; `incrRate`/`listByEmail`/`revokeByEmail`/`getAndConsume` are passed through only when present.

### The interface

```ts
interface MagicLinkStore {
  put(record: MagicLinkRecord): Promise<void>;
  getById(id: string): Promise<MagicLinkRecord | null>;
  consume(id: string): Promise<boolean>; // atomic CAS: true = consumed by this call
  incrRate?(email: string, ttlMs: number): Promise<{ count: number }>;
  listByEmail?(email: string): Promise<MagicLinkRecord[]>;
  revokeByEmail?(email: string): Promise<number>;
  getAndConsume?(id: string): Promise<{ record: MagicLinkRecord, consumed: boolean } | null>;
}
```

`incrRate` is required only when the caller sets `maxPerEmail`. `listByEmail` / `revokeByEmail` are required only for `listPendingForEmail` / `revokeAllForEmail`; with `listByEmail` present, `createMagicLink` applies the default pending-link cap. `getAndConsume` atomically consumes the record and returns it as it was before the call, with `consumed: true` when this call consumed it; `verifyMagicLink` then needs one store call instead of `getById` + `consume`.

## Errors

```js
import { MagicLinkError, ErrorCode } from '@exortek/magic-link';
```

| Code                | HTTP | Raised when |
| ------------------- | ---- | ----------- |
| `INVALID_ARGUMENT`  | 400  | Options object is missing, misshapen, or violates an invariant. |
| `INVALID_SECRET`    | 400  | Secret is under 32 bytes / wrong type. |
| `INVALID_PREFIX`    | 400  | Prefix doesn't match `/^[A-Za-z0-9_-]{1,32}$/`. |
| `RATE_LIMITED`      | 429  | `maxPerEmail` cap exceeded. |
| `STORE_ERROR`       | 500  | A store call failed (usually a DB outage); the store's error is on `err.cause`. `verifyMagicLink` reports it as `store_unavailable`. |
| `STORE_FULL`        | 503  | The store has no room for a new link or rate counter (memory store). |

## Highlights

- HMAC-signed, single-use tokens — the email never appears in the URL, only in the store.
- Opt-in per-email rate limiting so a spammer can't burn your mail budget.
- Two-phase preview → confirm flow for a "sign in as X?" confirmation step.
- Memory + Redis stores, zero non-`@exortek/*` runtime dependencies — you bring the mail driver.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
