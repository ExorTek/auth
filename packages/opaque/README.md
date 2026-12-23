# @exortek/opaque

> Opaque reference tokens for Node.js 22+ — random, unstructured tokens with no embedded payload, memory + Redis stores, RFC 7662 introspection and RFC 7009 revocation HTTP handlers. Zero non-`@exortek/*` runtime dependencies.

> **Not the OPAQUE PAKE protocol.** This package implements OAuth-style opaque *reference* tokens (RFC 6749 §1.4 / RFC 7662). For the OPAQUE PAKE (CFRG draft), see [`@cloudflare/opaque-ts`](https://www.npmjs.com/package/@cloudflare/opaque-ts).

[![npm](https://img.shields.io/npm/v/@exortek/opaque.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/opaque)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/opaque.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/opaque)](https://packagephobia.com/result?p=@exortek/opaque)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/opaque.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

## Why

A JWT carries its own claims — anyone can decode it, even without the signing key. An **opaque token** carries nothing: it's a random string, and the only way to learn anything about it is to ask the server that issued it. That's exactly what you want for a token whose lifetime and metadata need to be revocable at any moment (OAuth access tokens, short-lived reference tokens for a mobile client, session handles) — no waiting out an `exp`, no rotating a signing key to invalidate a batch. `@exortek/opaque` ships token generation, storage-backed create/verify/revoke, and the two RFCs every OAuth-style server needs on top: introspection (RFC 7662) so a resource server can ask "is this still good?", and revocation (RFC 7009) so a client can hand a token back.

📖 **Docs:** [**auth.memet.dev/opaque**](https://auth.memet.dev/opaque)

## Install

```bash
npm i @exortek/opaque
# or
yarn add @exortek/opaque
```

Node.js 22.10 or newer.

## Quick start

```js
import { create, verify, revoke } from '@exortek/opaque';
import { memoryStore } from '@exortek/opaque/stores';

const store = memoryStore(); // or redisStore(client) for multi-worker

const { token, hash, expiresAt } = await create({
  format: 'hex',
  store,
  expiresIn: '1h',
  metadata: { userId: 'usr_123', scope: 'read write' },
});
// → token = '3f9a...'  — hand this to the client, it's shown once.
// → hash  = the SHA-256 of token — what's actually stored.

const result = await verify(token, { store });
// → { valid: true, metadata: { userId: 'usr_123', scope: 'read write' } }
// → { valid: false, reason: 'not_found' }  — unknown, expired, or revoked

await revoke(token, { store });
```

## Token format

`generate()` is the entropy layer underneath `create()` — reach for it directly when you just need a random string, not a stored/verifiable token.

```js
import { generate } from '@exortek/opaque';

generate({ format: 'hex', bytes: 32 });
// → 64 hex chars

generate({ format: 'uuid4' });
generate({ format: 'crockford', bytes: 16 }); // no ambiguous glyphs, human-typeable
generate({ format: 'alphanumeric', length: 24 });

// Stripe-style prefix, e.g. for a token whose type should be recognisable in logs
generate({ format: 'prefixed', prefix: 'usr' });
// → 'usr_3f9a...'  (generator defaults to 'hex')

// Semantic label + entropy, generator and separator configurable
generate({ format: 'structured', version: 'v1', type: 'ref', generator: 'base58', separator: '.' });
// → 'v1.ref.5Hue…'
```

| `format`                        | Output                                                     |
| -------------------------------- | ------------------------------------------------------------ |
| `hex` / `base64url` / `base58` / `crockford` | Raw entropy, `bytes` long (default 32, 16 to 128) |
| `uuid4`                           | 122 random bits                                            |
| `alphanumeric`                    | `[A-Za-z0-9]`, `length` characters (default `bytes`, 22 to 256) |
| `prefixed`                       | `<prefix><separator><generator output>`                    |
| `structured`                     | `<version><separator><type><separator><generator output>` |

`generator` (default `'hex'`) selects which of the bare formats above produces the entropy segment for `prefixed` / `structured`.

Every token carries at least 128 random bits. `ulid` and `uuid7` are refused: they are mostly timestamp, and a monotonic ULID makes consecutive tokens differ only in their last character — guessable, which a bearer secret must never be.

## API

### `create(options)`

```ts
create({
  // token shape — same options as generate()
  format: OpaqueTokenFormat,
  bytes?: number, length?: number, generator?: string,
  prefix?: string, version?: string, type?: string, separator?: string,

  store: OpaqueStore,
  expiresIn: string | number | null, // REQUIRED — a duration, or null for a deliberately non-expiring token
  metadata?: Record<string, unknown>,
  hashAlgo?: 'sha256' | 'sha384' | 'sha512', // default 'sha256'
  now?: number,                      // override Date.now() for testing; a finite number of ms
}): Promise<{ token: string, hash: string, expiresAt?: Date }>
```

Only the hash is written to `store` — the raw `token` is returned once and never persisted, so a leaked store row can't be turned back into a usable token.

`hashAlgo` must be `'sha256'`, `'sha384'` or `'sha512'`, and `now`, when given, a finite number of milliseconds; anything else throws `INVALID_ARGUMENT` (in `verify` and `revoke` too). A token longer than 512 characters (a long `prefix`, `version` or `type`) is refused, because `verify` would never accept it. The record also stores the issue time (`_iat`) next to the expiry (`_exp`); both names are reserved in `metadata`.

### `verify(token, options)`

```ts
verify(token: string, {
  store: OpaqueStore,
  hashAlgo?: 'sha256' | 'sha384' | 'sha512',
  now?: number,                      // override Date.now() for testing; a finite number of ms
}): Promise<
  | { valid: true, metadata: Record<string, unknown> }
  | { valid: false, reason: 'not_found' | 'store_unavailable' }
>
```

Never throws for a bad token — unknown, malformed, expired, and revoked all collapse to `{ valid: false, reason: 'not_found' }` (`create` records the expiry inside the stored record and `verify` enforces it, so a store that ignores `expiresIn` cannot resurrect an expired token; a stored expiry that is not a number counts as expired). A token longer than 512 characters is `not_found` without being hashed or looked up. A store that fails is `reason: 'store_unavailable'`, not a throw: answer 503 and do not treat the token as invalid. A missing or empty `token` argument throws `INVALID_ARGUMENT`, so check that the request carries a bearer token before calling `verify`.

### `revoke(token, options)`

```ts
revoke(token: string, { store: OpaqueStore, hashAlgo?: HashAlgorithm }): Promise<boolean>
```

Deletes the store entry. Idempotent — returns `true` on the successful delete, `false` for any subsequent revoke of the same token and for a token that never existed (or is longer than 512 characters).

### `mask(token)`

```js
import { mask } from '@exortek/opaque';

mask('3f9ab2c1d4e5f6a7b8c9d0e1f2a3b4c5');
// → '3f9a…b4c5' — log-safe
```

## RFC 7662 / RFC 7009 HTTP handlers

Framework-agnostic — works with raw Node, Express, Fastify or any other framework. Both handlers read `req.body`, so the body must already be parsed (Express `express.json()` / `express.urlencoded()`, Fastify's built-in JSON parsing).

Handlers are framework-neutral. They return `{ status, body, headers }` — you write the response yourself, so you can add CORS, wrap the body in an envelope, log status codes, anything.

```js
import { introspectionHandler, revocationHandler } from '@exortek/opaque';

// authorize(req) authenticates the CALLER (the resource server) — required
// for introspection (RFC 7662 §2.1), optional for revocation.
const introspect = introspectionHandler({ store, authorize: req => isTrustedResourceServer(req) });
const revokeRoute = revocationHandler({ store });

// RFC 7662 — always 200, `active: false` for anything invalid.
app.post('/oauth/introspect', async (req, res) => {
  const { status, body, headers } = await introspect(req);
  res.set(headers).status(status).json(body);
});

// RFC 7009 — always 200 {}, whether or not the token existed. The
// RFC forbids error responses here: the client cannot do anything
// useful with them.
app.post('/oauth/revoke', async (req, res) => {
  const { status, body, headers } = await revokeRoute(req);
  res.set(headers).status(status).json(body);
});
```

Every returned `headers` includes the RFC-recommended defaults (`Content-Type: application/json` on introspection, `Cache-Control: no-store`, `Pragma: no-cache`) — merge and add anything else you want.

> **Security — both endpoints MUST be authenticated.** RFC 7662 §2.1 and RFC 7009 §2.1 require the caller to authenticate (resource-server credential, mTLS, HMAC, basic auth, …). `introspectionHandler` therefore requires an `authorize(req)` hook and answers `401 invalid_client` unless it returns `true` (it throws `INVALID_ARGUMENT` when built without one); `revocationHandler` accepts the same hook optionally.
>
> Whatever you pass to `create({ metadata })` is what introspection echoes back — do **not** stash PII, secrets, or internal identifiers there. Prefer the RFC 7662 §2.2 claim names (`sub`, `scope`, `client_id`, `exp`, `token_type`, `iss`, …).

```js
// Minimal Express gate — replace with your real auth.
import express from 'express';
import basicAuth from 'express-basic-auth';

const introspect = introspectionHandler({ store, authorize: () => true }); // basicAuth already authenticated the caller

app.post(
  '/oauth/introspect',
  basicAuth({ users: { 'resource-server': process.env.INTROSPECT_SECRET } }),
  express.urlencoded({ extended: false }),
  async (req, res) => {
    const { status, body, headers } = await introspect(req);
    res.set(headers).status(status).json(body);
  },
);
```

| Option       | Default    | Notes                                    |
| ------------ | ---------- | ------------------------------------------ |
| `store`      | —          | Required.                                |
| `hashAlgo`   | `'sha256'` | `'sha256'`, `'sha384'` or `'sha512'`; checked when the handler is built. |
| `tokenField` | `'token'`  | Field read off the parsed request body.  |
| `onError`    | —          | `(err) => void` called with the `OpaqueError` if `store.get`/`store.delete` fails. The handler still replies with the no-oracle default. |
| `authorize`  | —          | `(req) => boolean \| Promise<boolean>` — authenticates the caller. **Required** for `introspectionHandler`; optional for `revocationHandler`. |

Metadata is echoed verbatim by introspection. The response's `active` field is always ours, and so are `exp` and `iat` (seconds since epoch) when the record has an expiry / issue time — metadata keys of the same name get shadowed. Records written before `iat` was stored report `exp` only.

See [`examples/express-server.js`](https://github.com/ExorTek/auth/tree/master/packages/opaque/examples/express-server.js) and [`examples/fastify-server.js`](https://github.com/ExorTek/auth/tree/master/packages/opaque/examples/fastify-server.js) in the repository for a runnable version (they are not in the npm package).

## Stores

`@exortek/opaque/stores` ships two implementations. Any object matching the `OpaqueStore` interface works.

- **`memoryStore(options?)`** — in-process, lazy expiry check on `get` plus a background sweep (`sweepMs`, default 60000). Records are copied in and out. At `maxEntries` (default 100000) expired entries are dropped first; if it is still full of live tokens, `set` throws `STORE_FULL` (branch on `err.code`) rather than evicting one. Not cluster-safe. Fine for dev / single-node prod / tests.
- **`redisStore(client, options?)`** — one key per token (`<keyPrefix><hash>`), native Redis `PX` TTL. Cluster-safe. Takes an `ioredis` (5, 6) or `node-redis` (4.6, 5, 6) client on Redis 6.2 or later; any other client is refused. `options.keyPrefix` defaults to `'opaque:'`.
- **`customStore(impl)`** — wrap your own DB-backed implementation. Validates `set`/`get`/`delete` exist at construction time and wraps sync return values in a Promise.

### The interface

```ts
interface OpaqueStore {
  set(key: string, value: Record<string, unknown>, options?: { expiresIn?: string | number }): Promise<void>;
  get(key: string): Promise<Record<string, unknown> | null>; // must return null once expired
  delete(key: string): Promise<boolean>;
}
```

## Errors

```js
import { OpaqueError, ErrorCode } from '@exortek/opaque';
```

| Code               | HTTP | Raised when                                                       |
| ------------------ | ---- | --------------------------------------------------------------------- |
| `INVALID_ARGUMENT` | 400  | Options object is missing, misshapen, or violates an invariant.  |
| `STORE_ERROR`      | 500  | `create` / `revoke` could not reach the store; its error is on `err.cause`. |
| `STORE_FULL`       | 503  | `create` hit a store at capacity. |

Expected verify failures do NOT throw — they surface as `{ valid: false, reason }`. See [`verify(token, options)`](#verifytoken-options).

## Highlights

- Random, unstructured tokens — nothing to decode, only the store knows what a token means.
- `create` / `verify` / `revoke` never leak whether a token existed to the wrong caller.
- RFC 7662 introspection and RFC 7009 revocation HTTP handlers, framework-agnostic.
- Memory + Redis stores, zero non-`@exortek/*` runtime dependencies.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
