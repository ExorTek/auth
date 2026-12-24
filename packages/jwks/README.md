# @exortek/jwks

> JSON Web Key Set (RFC 7517 §5) for Node.js 22+ — local key set with zero-downtime rotation, remote JWKS URI fetching with kid-miss refetch, HTTP handler for `/.well-known/jwks.json`. Zero non-`@exortek/*` runtime dependencies. Built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/jwks.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/jwks)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/jwks.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/jwks)](https://packagephobia.com/result?p=@exortek/jwks)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/jwks.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

📖 **Docs:** [**auth.memet.dev/jwks**](https://auth.memet.dev/jwks)

## Why

Two complementary halves:

- **Local key set** — generate keys, sign, rotate with grace period, serve the public JWKS.
- **Remote JWKS** — fetch, cache, auto-refetch on kid miss, resolve `(header) → KeyObject` for `@exortek/jwt` and `@exortek/jws` verify.

## Install

```bash
npm i @exortek/jwks
# or
yarn add @exortek/jwks
```

Node.js 22.10 or newer.

## Quick start

### Local key set (signing side)

```js
import { createLocalKeySet } from '@exortek/jwks/local';

const ks = await createLocalKeySet([
  { alg: 'ES256', kid: 'sig-2024' },
]);

// Sign with the active key
const { kid, alg, privateJwk } = ks.getSigningKey('ES256');

// Serve /.well-known/jwks.json (Node.js / Express / Fastify)
app.get('/.well-known/jwks.json', ks.handler());

// Zero-downtime rotation
const newKey = await ks.rotate({ alg: 'ES256' });
// Old key stays in the JWKS for 24h (default grace period) so
// in-flight tokens signed with it can still verify.
```

### Remote JWKS (verifying side)

```js
import { createRemoteJWKS } from '@exortek/jwks/remote';
import { verify } from '@exortek/jwt';

const resolver = createRemoteJWKS(
  'https://auth.example.com/.well-known/jwks.json',
);

// Pass as the key resolver — fetches and caches automatically.
// The alg allowlist is required: list the algorithms the issuer signs with.
const { payload } = await verify(token, resolver, { alg: ['ES256'] });
```

## API — Local key set

### `createLocalKeySet(specs, options?)`

```ts
createLocalKeySet(
  specs: KeySpec[],       // [{ alg: 'ES256', kid?: 'sig-2024', curve?, modulusLength? }]
  options?: {
    gracePeriod?: string | number,  // default '24h' — how long a retired key stays
  },
): Promise<LocalKeySet>
```

Supported algorithms: `ES256`, `ES256K`, `ES384`, `ES512`, `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `EdDSA`.

`curve` must be one the alg signs with: `P-256` for `ES256`, `secp256k1` for `ES256K`, `P-384` for `ES384`, `P-521` for `ES512`, `Ed25519` (default) or `Ed448` for `EdDSA`. Any other curve throws `INVALID_ARGUMENT` at creation and at `rotate`; `addKey` applies the same table. `gracePeriod` must be a non-negative duration.

Returns a `LocalKeySet` with:

| Method / Property | Description |
|---|---|
| `toJSON()` | Public JWK Set `{ keys: [...] }` — safe for JSON.stringify |
| `getSigningKey(alg?)` | Active signing key entry (newest non-retired matching `alg`) |
| `kids` | All kid values (active + grace-period retired) |
| `size` | Key count (active + grace-period retired) |
| `rotate(options)` | Retire current key for `alg`, generate replacement |
| `addKey(privateJwk)` | Import an existing key pair (must have `kid` and `alg`) |
| `handler(options?)` | HTTP handler `(req, res) => void` for `/.well-known/jwks.json` |
| `resolve(header)` | `async ({ kid, alg? }) => KeyObject` — resolver for verify |

#### `handler(options?)`

Returns a plain `(req, res) => void` using the raw Node.js `http.ServerResponse` API (`writeHead` + `end`). Works with raw Node and Express directly; with Fastify, it unwraps `reply.raw` automatically.

```ts
handler({
  cacheControl?: string,  // default 'public, max-age=300'
}): (req, res) => void
```

#### `resolve(header)`

Resolver function for `jwt.verify(token, ks.resolve, { alg: [...] })`. Looks up by `kid`, validates `alg` if provided. Like the remote resolver, it refuses a key whose `use` is not `sig` or whose `key_ops` lacks `verify` (`KEY_NOT_FOUND`).

```js
const key = await ks.resolve({ kid: 'sig-2024', alg: 'ES256' });
```

## API — Remote JWKS

### `createRemoteJWKS(uri, options?)`

```ts
createRemoteJWKS(
  uri: string,                      // must be https (or http with allowInsecure), without user:pass@
  options?: RemoteJWKSOptions,
): Resolver & { reload, cachedKids }
```

Options:

| Option | Default | Description |
|---|---|---|
| `cache` | `true` | `false` treats the key set as expired on every call: it is refetched whenever `cooldownMs` allows |
| `cacheTtl` | `'10m'` | Cache lifetime (ms or duration string) |
| `maxCacheKeys` | `100` | Max cached KeyObjects (LRU eviction) |
| `cooldownMs` | `10000` | Min ms between refetches on kid-miss |
| `timeout` | `5000` | Fetch timeout in ms |
| `allowInsecure` | `false` | Allow `http://` URIs |
| `staleWhileError` | `false` | Serve stale cache when refetch fails |
| `maxStale` | `Infinity` | With `staleWhileError`, how long past `cacheTtl` stale keys may still be served (ms or duration string) |
| `signal` | — | `AbortSignal` forwarded to fetch |
| `headers` | — | Extra headers on the fetch request |
| `onInvalidKey` | — | `(header, error) => void` — called on kid-not-found, alg mismatch, or a key that cannot be imported; an error it throws is ignored |
| `maxResponseSize` | `1048576` | Max bytes accepted from the endpoint |
| `allowHost` | — | `(hostname, url) => boolean \| Promise<boolean>` — awaited before every fetch; only `true` lets the request through |

`maxResponseSize`, `timeout`, `cooldownMs` and `maxCacheKeys` must be non-negative integers, `cacheTtl` and `maxStale` non-negative durations; anything else (`'1mb'`, `NaN`) throws `INVALID_ARGUMENT` at creation. A URI with credentials (`https://user:pass@…`) is refused: send them with `headers`. Fetch failures are `FETCH_FAILED` with the underlying error as `cause`; the message shows the URL without its query string.

`allowHost` gates a URI chosen by someone other than the operator (a client's registered `jwks_uri`). A synchronous answer is also checked at creation, so a refused host fails early. The gate sees the host name, not the address it resolves to at connect time: put an address check in a custom agent or an egress proxy.

The returned resolver has `async (header) => KeyObject` signature plus:

- **`reload()`** — refetch now, ignoring `cacheTtl` and `cooldownMs`. The key set in use is replaced only when the fetch succeeds; after a failed `reload()`, the cached set counts as stale and resolves fail closed with `FETCH_FAILED` (even for a `kid` already in the cache) until a fetch succeeds, unless `staleWhileError: true` (with `maxStale`) is set. A fetch already in flight is awaited first.
- **`cachedKids()`** — kid values currently in cache.

#### Key selection

A token with a `kid` selects the key carrying that `kid`; duplicate kids are disambiguated by `alg`. A token without `kid` must declare `alg` and is accepted only when exactly one key in the set is compatible — it is never tried against every key. Keys whose `use` is not `sig`, or whose `key_ops` lacks `verify`, never verify signatures. Ambiguity is refused with `KEY_NOT_FOUND`; a `kid` whose key declares a different `alg` is `ALG_MISMATCH`. A key that passes validation but cannot be imported (a point off its curve) is `KEY_NOT_FOUND` with the import error as `cause`, and is dropped from the cached set.

#### Caching and kid-miss refetch

On the first call (or after `cacheTtl` expires) the JWKS is fetched. Subsequent resolves hit the in-memory cache. When a `kid` is not in cache, the endpoint is re-fetched once (rate-limited by `cooldownMs`) to handle provider-side key rotation without waiting for TTL expiry.

Concurrent callers coalesce onto a single in-flight fetch — no thundering herd.

#### Stale-while-error

When `staleWhileError: true`, a failed refetch serves keys from the previous successful fetch instead of throwing. Set `maxStale` to bound how long. With the default `staleWhileError: false`, an expired cache is never served: every call fails with `FETCH_FAILED` until a refetch succeeds, including calls inside `cooldownMs`. First-time failures (no cache at all) still throw.

```js
const resolver = createRemoteJWKS('https://auth.example.com/jwks', {
  staleWhileError: true,
  maxStale: '1h', // without it the stale window has no end
});
// If auth.example.com goes down, cached keys keep working past cacheTtl, for at most 1 hour
```

## Integration with `@exortek/jwt`

```js
import { sign, verify } from '@exortek/jwt';
import { createLocalKeySet } from '@exortek/jwks/local';
import { createRemoteJWKS } from '@exortek/jwks/remote';

// Signing side
const ks = await createLocalKeySet([{ alg: 'ES256' }]);
const { kid, alg, privateJwk } = ks.getSigningKey();
const token = await sign({ sub: 'usr_123' }, privateJwk, { kid, alg, expiresIn: '15m' });

// Verifying side
const resolver = createRemoteJWKS('https://auth.example.com/.well-known/jwks.json');
const { payload } = await verify(token, resolver, { alg: ['ES256'] });
```

## Errors

```js
import { JwksError, ErrorCode } from '@exortek/jwks';

// ErrorCode.INVALID_ARGUMENT — bad options (status 400)
// ErrorCode.FETCH_FAILED     — network/response error (status 502)
// ErrorCode.KEY_NOT_FOUND    — no matching key (status 401)
// ErrorCode.ALG_MISMATCH     — key found, alg differs (status 401)
```

Renamed in 2.0.0: `KID_NOT_FOUND` → `KEY_NOT_FOUND`; `ErrorCode.KID_NOT_FOUND` remains as a deprecated alias with the new value.

Branch on `err.code`, never on the message.

`@exortek/jwt` `verify` does not wrap what a resolver throws. A `JwksError`
raised while resolving the key (`KEY_NOT_FOUND`, `ALG_MISMATCH`, `FETCH_FAILED`)
surfaces from `verify` as a `JwksError`; token failures stay `JwtError`. Check
both classes and branch on `err.code`:

```js
import { JwtError } from '@exortek/jwt';
import { JwksError } from '@exortek/jwks';

try {
  await verify(token, resolver, { alg: ['ES256'] });
} catch (err) {
  if (err instanceof JwksError) {
    // KEY_NOT_FOUND, ALG_MISMATCH, FETCH_FAILED — key lookup failed
  } else if (err instanceof JwtError) {
    // INVALID_SIGNATURE, TOKEN_EXPIRED, … — the token itself was rejected
  } else {
    throw err;
  }
}
```

## When to reach for something else

- **You need to generate/import/export individual JWK key pairs.** Use `@exortek/jwk`.
- **You need to sign or verify JWTs.** Use `@exortek/jwt` — pass a JWKS resolver as the key argument.
- **You need raw JWS sign/verify.** Use `@exortek/jws`.

## Highlights

- Local key set with zero-downtime rotation — a grace period keeps retired keys verifiable.
- Ready-made HTTP handler for `/.well-known/jwks.json`, works with raw Node, Express, and Fastify.
- Remote JWKS fetching with in-memory caching, kid-miss refetch, and thundering-herd coalescing.
- Drop-in resolver for `@exortek/jwt` / `@exortek/jws` verify, zero non-`@exortek/*` runtime dependencies.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
