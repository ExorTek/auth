# @exortek/shared

Private workspace utilities. Never published — this package is
consumed only within the monorepo, and every consumer bundles the
source files inline via their own build step. The published tarball
of each consumer therefore declares **zero** `@exortek/*` runtime
dependencies.

## Why

Every shipped package was carrying its own copy of the same
low-level primitives: base64url codec, per-key mutex, length-safe
`timingSafeEqual`, human-duration parser, algorithm registry, and so
on. Each copy could — and did — drift from the others.

This package is the single source of truth. Consumers import via
subpath (`@exortek/shared/base64url`), the bundler resolves the
workspace symlink and inlines the source, and the published tarball
ends up with the code but not the workspace dep.

## Layout

Flat — one module per file, subpath === filename.

```
src/
  algorithms.js      signing algorithm factories + createRegistry (RFC 7518/8037/8812)
  asserts.js         make… factories for per-package argument guards
  base32.js          RFC 4648 §6 codec (case-insensitive decode)
  base64.js          RFC 4648 §4 codec (default unpadded, { pad: true } opt-in)
  base64url.js       RFC 4648 §5 codec (strict, canonical)
  bounded-map.js     capacity-bounded Map for the memory stores
  bytes.js           string / Buffer / Uint8Array → Buffer coercion
  cookie.js          RFC 6265 parser + strict Set-Cookie serialiser
  crit.js            JWS `crit` header validation (RFC 7515 §4.1.11)
  crockford.js       Crockford Base32 codec + ALPHABET
  curves.js          JWK ↔ Node curve names and key sizes
  custom-store.js    factory for the customStore(impl) wrapper
  duration.js        human-duration parser → integer ms
  ecdsa.js           EC coordinate sizes (re-export from curves.js)
  errors.js          BaseError — shared error base class
  fastify-plugin.js  mark a Fastify plugin to skip encapsulation
  fetch-capped.js    fetch with timeout and response size cap
  hmac.js            createHmac wrapper with encoding shortcut
  http.js            appendSetCookieHeader (framework-agnostic)
  incr-store.js      atomic TTL counter store (memory / Redis)
  key-resolver.js    verify-side polymorphic key resolver
  lookup-own.js      own-property table lookup
  mutex.js           per-key async mutex
  normalize-key.js   JWK / Buffer / KeyObject → KeyObject factory
  predicates.js      non-throwing type predicates for dispatch/branch sites
  random.js          CSPRNG randomBuffer(size) with validation
  record-store.js    owner-indexed record store (memory / Redis)
  redis-guard.js     duck-type check for Redis-compatible clients
  redis-helpers.js   Redis client-shape compatibility (ioredis, node-redis, Upstash)
  registry-store.js  token blacklist / refresh registry (jwt, paseto)
  polymorphic.js     resolveOrCall / resolveHashFn / resolveEncoding
  sample.js          bias-free rejection sampling (alphabet + uint16)
  secret.js          HMAC shared-secret input handling
  signed-token.js    <prefix>.<payload>.<HMAC-SHA256> token codec (challenge, magic-link)
  store-error.js     wraps shared-store call failures
  timing-safe.js     length-safe constant-time compare (no throw on length mismatch)
  token-pair.js      access + refresh pair with reuse detection (jwt, paseto)
  token-size.js      size guard for untrusted tokens
  validate.js        tiny schema builder — int / positiveInt / bytes / func / object / union / …
```

Import via flat subpaths: `@exortek/shared/base64url`,
`@exortek/shared/duration`, `@exortek/shared/mutex`, …

## Consumer pattern — thin wrappers

Shared utilities throw plain `Error` / `TypeError`. Each package keeps
a thin internal wrapper that translates failures into its own typed
error class at the surface boundary:

```js
// packages/jwt/src/internal/base64url.js
import * as sb from '@exortek/shared/base64url';
import { JwtError, ErrorCode } from './errors.js';

export function decode(text) {
  try {
    return sb.decode(text);
  } catch (err) {
    throw new JwtError(ErrorCode.INVALID_TOKEN, err.message);
  }
}
```

Error classes themselves come from the shared base class — one
subclass per package:

```js
// packages/session/src/errors.js
import { BaseError } from '@exortek/shared/errors';

export class SessionError extends BaseError {
  static statuses = { INVALID_ARGUMENT: 400 /* … */ };
  static defaultStatus = 500;
}
```

`err instanceof SessionError` keeps working in downstream code, and a
package that wants no HTTP `status` at all (e.g. `@exortek/crypto`)
simply declares no `statuses`.

## Argument-guard binding — `internal/guards.js`

Every package binds `@exortek/shared/asserts` to its own error class
once, in `src/internal/guards.js`, and every call site imports from
that local file:

```js
// packages/<pkg>/src/internal/guards.js
import { makeAssertString, makeAssertPositiveInt, makeInvalidArgument } from '@exortek/shared/asserts';
import { PasswordError, ErrorCode } from '../errors.js';

const wrap = (message, extra) => new PasswordError(ErrorCode.INVALID_ARGUMENT, message, extra);

export const assertString = makeAssertString(wrap);
export const assertPositiveInt = makeAssertPositiveInt(wrap);
export const invalidArgument = makeInvalidArgument(wrap);
```

```js
// call site — throws the package's own typed error
import { assertPositiveInt, invalidArgument } from './internal/guards.js';
assertPositiveInt(options.iterations, 'options.iterations');
if (bytes.length < 16) throw invalidArgument('secret too short');
```

- Each guard is a `make…` factory taking the package's `wrap`. Import only
  the factories the package calls: an unused import ships dead code.
- `invalidArgument(msg, { cause })` — construct (don't throw) the
  bound error; use for `throw invalidArgument('…')` sites that don't
  fit `X must be Y`.
- `parse(schema, input, path?)` (from `makeParse`) — bridge from
  `@exortek/shared/validate` schemas to the bound error class.

## Predicates — `predicates.js`

Non-throwing type predicates, the companion to `asserts`. The two APIs
carve up type-checking by intent:

- **Throw-guard at a function boundary** → `asserts`. A bad shape
  should raise the caller's typed error class, so use
  `assertObject` / `assertString` / … bound in the package's `internal/guards.js`.
- **Dispatch / branch / fallback** where the wrong shape is meant to be
  handled instead of thrown → `predicates`.

```js
import { isObject, isFunction } from '@exortek/shared/predicates';

// Session middleware accepts either a config object or an already-built manager.
const sessions =
  isObject(configOrManager) && isFunction(configOrManager.issue)
    ? configOrManager
    : createSessionManager(configOrManager);
```

Do **not** replace a throw-guard with an `if (!isX(v)) throw new
PkgError(...)` pattern — that bypasses the package's guards binding
and duplicates the work `assert*` already handles correctly.

Exports: `isObject`, `isString`, `isNonEmptyString`, `isFunction`,
`isBytes`, `isNumber`, `isBoolean`, `isUndefined`, `isBigInt`,
`isSymbol`, `isNull`, `isNullish`, `isArray`, `isBuffer`,
`isUint8Array`, `isTrue`, `isFalse`, `isFiniteNumber`, `isInteger`. `isObject` rejects `null` and arrays but accepts plain
objects **and** class instances (Node `KeyObject`, `URL`, user classes)
— duck-typed, not prototype-restricted.

**Path-naming convention** for the `name` argument: `<publicFn>[.options|.config][.<field>]`
— e.g. `'createUser.name'`, `'scrypt.options.r'`, `'pepper.wrap.password'`.
