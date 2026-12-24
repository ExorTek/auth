# @exortek/jwt

> JSON Web Token for Node.js 22+ — **RFC 7519** (JWT core) + **RFC 8725** (BCP) + **RFC 9068** (OAuth 2.0 profile). Zero-dependency, built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/jwt.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/jwt)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/jwt.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/jwt)](https://packagephobia.com/result?p=@exortek/jwt)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![license](https://img.shields.io/npm/l/@exortek/jwt.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

Sign and verify JSON Web Tokens with the algorithm matrix `jose`
supports (HS/RS/PS/ES/EdDSA + secp256k1) plus twelve differentiators
you don't get from `jsonwebtoken` / `jose` / `fast-jwt` — headlined by
**`tokenPair` with reuse detection**, the RFC 6749 §10.4 pattern every
production JWT flow reinvents by hand.

📖 **Docs:** [**auth.memet.dev/jwt**](https://auth.memet.dev/jwt)

## Why

The JWT space has three big libraries and each leaves gaps:

- **`jsonwebtoken`** — 30M downloads/week, callback-first, algorithm
  allowlist is *optional* (`algorithms: ['HS256']` easy to forget →
  #1 CVE class of the past decade), no built-in refresh / rotation /
  revocation.
- **`jose`** — modern and runtime-agnostic; that runtime-agnosticism
  brings ~100 modules of bloat, verbose `SignJWT` class ceremony, and
  still no token pair / blacklist / middleware.
- **`fast-jwt`** — speed-focused; minimal claims validation, no
  rotation / revocation.

`@exortek/jwt` is server-only, zero-dep, and refuses to let the caller
opt out of the checks that matter.

## The twelve differentiators

1. **`tokenPair` with reuse detection.** Refresh rotation, RFC 6749
   §10.4 — reuse detected → the whole family is revoked with
   `REFRESH_REUSED`. No other lib ships this.
2. **Mandatory `alg` allowlist on verify.** Omission raises
   `MISSING_ALG_ALLOWLIST`.
3. **`alg: 'none'` refused everywhere.** No flag can enable it.
4. **Blacklist store** — memory + Redis + custom, with 3 GC strategies.
5. **Custom-fn escape hatch on every knob** — `hashFn`, `generate`,
   `issuer` / `audience` predicates, encoding.
6. **`typ` enforcement** with `at+jwt` allowlisting (RFC 9068).
7. **`maxAge` — iat freshness policy** for leaked-token mitigation.
8. **`scope` validation first-class** (`requiredScopes: ['read:users']`).
9. **`peek`** — signature-verified inspection without claim checks.
10. **`sign` metadata return** — `{ token, jti, expiresAt, issuedAt, alg, kid }`.
11. **`aud` array + `iss` array on verify** — multi-tenant native.
12. **PEM string + X.509 certificate input** — `fs.readFileSync` friendly.

## Install

```bash
npm install @exortek/jwt
```

Optional Redis peer deps only if you use the Redis store:

```bash
npm install ioredis      # or:
npm install redis
```

Requires **Node.js 22.10 or newer**.

## Quick start

```js
import { sign, verify } from '@exortek/jwt'
import { randomBytes } from 'node:crypto'

const secret = randomBytes(32)

const token = await sign(
  { userId: 1, role: 'admin' },
  secret,
  { alg: 'HS256', expiresIn: '15m', issuer: 'api.myapp.com' },
)

const { header, payload } = await verify(token, secret, {
  alg: ['HS256'],
  issuer: 'api.myapp.com',
  clockTolerance: '10s',
})
```

> **Durations.** A bare number is **seconds** in this package. `@exortek/jwe` and `@exortek/paseto` read a bare number as milliseconds, so always pass a unit (`'15m'`) when you move between them.

PEM / X.509 cert input (`fs.readFileSync` friendly):

```js
import { readFileSync } from 'node:fs'
const priv = readFileSync('./private.pem', 'utf8')
const pub  = readFileSync('./public.pem',  'utf8')     // or a .crt X.509 file

const token = await sign(payload, priv, { alg: 'RS256', expiresIn: '15m' })
await verify(token, pub, { alg: ['RS256'] })
```

Async key resolver (kid-based JWKS lookup):

```js
await verify(token, async header => jwksStore.get(header.kid), {
  alg: ['ES256'],
})
```

**Time claims.** `verify` requires `exp` by default: a token without one raises
`MISSING_CLAIM` unless you pass `requireExp: false`. A token is expired from its
`exp` second on (`now >= exp + clockTolerance`, RFC 7519 §4.1.4), and an `iat`
later than `now + clockTolerance` is refused (`INVALID_PAYLOAD`) whether or not
`maxAge` is set. `currentDate` must be a valid `Date`.

**`typ`** is compared as a media type (RFC 7515 §4.1.9): `typ: 'at+jwt'` matches
`at+jwt`, `AT+JWT` and `application/at+jwt`.

**Option types are checked.** `requiredClaims`, `requiredScopes` and `typ` lists
must hold strings, `knownCriticalHeaders` may not be a string, and
`maxTokenSize` must be a non-negative integer; anything else raises
`INVALID_ARGUMENT`.

**`options.header` on sign** may not carry `alg`, `crit` or `b64` (set `crit`
with the `crit` option); `typ`, `kid` and `cty` must be strings. The top-level
`typ` / `kid` options win over the bag. A JWT is always signed with a `typ`
header (`'JWT'` by default); to sign a JWS without `typ`, use `@exortek/jws`.

`peek` for audit paths that need identity even from expired tokens:

```js
import { peek } from '@exortek/jwt'

const { payload } = await peek(token, key, { alg: ['ES256'] })
logger.info({ userId: payload.userId })   // signature-verified, claim checks skipped
```

## Token pair (refresh + reuse detection)

```js
import { tokenPair } from '@exortek/jwt/token-pair'
import { createStore } from '@exortek/jwt/stores'

const store = createStore('memory', { gc: { strategy: 'interval' } })

const { accessToken, refreshToken, familyId } = await tokenPair.create(
  { userId: 1, sub: 'user-1' },
  {
    secret: { access: accessSecret, refresh: refreshSecret },
    access:  { alg: 'ES256', expiresIn: '15m', jwtId: true },  // jwtId puts a jti in every access token
    refresh: { expiresIn: '7d', store },  // opaque by default — random bytes, no alg needed
  },
)

// On refresh:
try {
  const next = await tokenPair.rotate(refreshToken, {
    secret: { access: accessSecret, refresh: refreshSecret },
    access:  { alg: 'ES256', expiresIn: '15m' },
    refresh: { expiresIn: '7d', store },
    detectReuse: true,          // default
    reuseWindow: 5,             // seconds grace for network races, at most 60
  })
} catch (err) {
  if (err.code === 'REFRESH_REUSED') {
    // Family was revoked — force re-login.
  }
}

// Explicit revocation:
await tokenPair.revoke(refreshToken, { store })
await tokenPair.revokeAll(familyId,   { store })
```

`tokenPair.revoke` works on refresh tokens, which are looked up by the hash of the plaintext. A blacklist of signed JWT access tokens is different: set `access.jwtId` so every token carries a `jti`, and key the blacklist on it, never on the token string or its hash. With `refresh.opaque: false` the refresh token is also a signed JWT, but the store lookup still hashes the full plaintext, so revoke and rotate are unaffected. ECDSA signatures (`ES256`, `ES384`, `ES512`, `ES256K`) are malleable, so one signed token has two valid serializations.

## Modules

| Subpath                                                | Purpose                                                                                       |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------- |
| [`@exortek/jwt`](https://github.com/ExorTek/auth/blob/master/packages/jwt/src/index.js)             | `sign`, `verify`, `peek`, `decode`, `decodeProtectedHeader`                                    |
| [`@exortek/jwt/token-pair`](https://github.com/ExorTek/auth/blob/master/packages/jwt/src/token-pair.js) | `tokenPair.create / .rotate / .revoke / .revokeAll / .verifyAccess` with RFC 6749 §10.4 reuse detection |
| [`@exortek/jwt/stores`](https://github.com/ExorTek/auth/blob/master/packages/jwt/src/stores.js)     | `createStore('memory' \| 'redis' \| 'custom', ...)` with interval / lazy / lru GC strategies; `createMemoryStore`, `createRedisStore` |

## Error handling

Every failure throws `JwtError` with a stable `ErrorCode`. Branch on
`code`, never on the message.

```js
import { JwtError, ErrorCode } from '@exortek/jwt'

try {
  await verify(token, key, { alg: ['ES256'] })
} catch (err) {
  if (!(err instanceof JwtError)) throw err
  switch (err.code) {
    case ErrorCode.MISSING_ALG_ALLOWLIST:    /* forgot options.alg — config bug */    break
    case ErrorCode.ALGORITHM_NONE_FORBIDDEN: /* attacker sent alg:none */              break
    case ErrorCode.TOKEN_EXPIRED:            /* refresh or reject */                   break
    case ErrorCode.TOKEN_TOO_OLD:            /* maxAge tripped */                      break
    case ErrorCode.INVALID_SIGNATURE:        /* tampered */                            break
    case ErrorCode.INVALID_KEY:              /* alg confusion / short secret */        break
    case ErrorCode.INVALID_AUDIENCE:         /* aud mismatch */                        break
    case ErrorCode.REFRESH_REUSED:           /* family revoked — force login */        break
    // …
  }
}
```

Resolver failures are not wrapped. When the `key` argument is a resolver from
`@exortek/jwks`, an error the resolver throws (`KEY_NOT_FOUND`, `ALG_MISMATCH`,
`FETCH_FAILED`) reaches the caller as a `JwksError`, not a `JwtError`. Only
`KEY_NOT_FOUND` from a key array (no entry matches) and key-shape failures such as
`INVALID_KEY` are `JwtError`s. Check both classes and branch on `err.code`:

```js
import { verify, JwtError } from '@exortek/jwt'
import { JwksError } from '@exortek/jwks'
import { createRemoteJWKS } from '@exortek/jwks/remote'

const resolver = createRemoteJWKS('https://issuer.example/.well-known/jwks.json')

try {
  await verify(token, resolver, { alg: ['ES256'] })
} catch (err) {
  if (err instanceof JwksError) {
    // KEY_NOT_FOUND, ALG_MISMATCH, FETCH_FAILED — key lookup failed
  } else if (err instanceof JwtError) {
    // INVALID_SIGNATURE, TOKEN_EXPIRED, … — the token itself was rejected
  } else {
    throw err
  }
}
```

All codes: `INVALID_ARGUMENT`, `INVALID_TOKEN`, `INVALID_HEADER`,
`INVALID_PAYLOAD`, `INVALID_SIGNATURE`, `INVALID_KEY`,
`UNSUPPORTED_ALGORITHM`, `ALGORITHM_MISMATCH`,
`ALGORITHM_NONE_FORBIDDEN`, `MISSING_ALG_ALLOWLIST`, `TOKEN_EXPIRED`,
`TOKEN_NOT_YET_VALID`, `TOKEN_TOO_OLD`, `TOKEN_TOO_LARGE`,
`INVALID_ISSUER`, `INVALID_AUDIENCE`, `INVALID_SUBJECT`,
`INVALID_NONCE`, `INVALID_TYP`, `INSUFFICIENT_SCOPE`, `MISSING_CLAIM`,
`CRIT_UNSUPPORTED`, `KEY_NOT_FOUND`, `REFRESH_REUSED`, `REVOKED`,
`STORE_ERROR`.

## Why not

Deliberate omissions — these will **not** be added:

- `alg: 'none'` (any flag path)
- Callback-style API (Promise-only; Node 22+)
- Synchronous `sign` / `verify`
- `ignoreExpiration` / `ignoreNotBefore` (`peek` is the safe alternative)
- `mutatePayload` (payload is always immutable)
- `allowInsecureKeySizes` / `allowInvalidAsymmetricKeyTypes` (footguns)
- `zip: 'DEF'` compression (fringe use, unlocks decompression bombs)
- `x5u` URL fetch (SSRF surface)
- SHA-1 based algorithms

## Roadmap

Framework middleware (fastify/express), `bindTo` fingerprint
binding, `extractBearer` helper, secret rotation manager, nested JWT
(JWS + JWE), introspection helper (RFC 7662), DPoP (RFC 9449), JAR
(RFC 9101), OpenTelemetry hooks, MongoDB + SQLite store adapters,
`x5c` / `x5t` header handling.

## Post-quantum

ML-DSA (FIPS 204) / ML-KEM (FIPS 203) will land when `node:crypto`
exposes them on every supported Node.js line and `draft-ietf-jose-pqc`
is final.
Until then, `@noble/post-quantum` is the credible JS alternative you
plug into your own code path.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](https://github.com/ExorTek/auth/blob/master/packages/jwt/CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
