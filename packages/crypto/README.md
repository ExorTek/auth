# @exortek/crypto

> Zero-dependency cryptographic primitives for Node.js — built on `node:crypto`.

[![npm](https://img.shields.io/npm/v/@exortek/crypto.svg?color=cb3837)](https://www.npmjs.com/package/@exortek/crypto)
[![tests](https://github.com/ExorTek/auth/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/ExorTek/auth/actions/workflows/ci.yml)
[![node](https://img.shields.io/node/v/@exortek/crypto.svg?color=339933)](https://nodejs.org)
[![install size](https://packagephobia.com/badge?p=@exortek/crypto)](https://packagephobia.com/result?p=@exortek/crypto)
[![types](https://img.shields.io/badge/types-included-3178C6)](https://auth.memet.dev/#install)
[![zero-deps](https://img.shields.io/badge/dependencies-0-brightgreen)](./package.json)
[![license](https://img.shields.io/npm/l/@exortek/crypto.svg?color=blue)](https://github.com/ExorTek/auth/blob/master/LICENSE)

Hash, HMAC, KDFs, authenticated encryption, asymmetric signatures, timing-safe compare, sealed tokens, CSPRNG helpers,
and encoders — all built directly on `node:crypto`. No runtime dependencies, no polyfills, pure ESM with a matching CJS
output.

📖 **Docs:** [**auth.memet.dev**](https://auth.memet.dev/crypto)

## Why

Node's `crypto` module is powerful but full of foot-guns — nonce reuse, wrong padding, non-timing-safe compares,
incompatible signature encodings, inconsistent option shapes. Every auth-adjacent codebase re-implements the same 30
helpers on top of it, badly. `@exortek/crypto` ships them once, correctly:

- **Ergonomic by default.** `random.pin(6)` never returns `'000000'`. `verifyHmac` and `compare` check a MAC timing-safely, so
  you never write `hmac(…) === mac`. `cipher.seal(payload, secret, { ttl: '1h' })` mints a tamper-proof token you can put in a URL.
- **Framework-agnostic.** No Express or Fastify coupling.
- **Zero deps.** `node:crypto` is the only runtime input. `dist` is a few kilobytes per subpath.
- **JSDoc → `.d.ts`.** Pure JavaScript source, TypeScript types emitted at build. IDE hints work without a `.ts` in
  sight.

## Install

```bash
npm  install @exortek/crypto
yarn add     @exortek/crypto
pnpm add     @exortek/crypto
```

Requires **Node.js 22.10 or newer**.

## Quick start

```js
// `random` and `cipher` are namespace objects; the hash and signature
// primitives are named exports (there is no `hash` / `sign` namespace —
// those names belong to the `hash()` and `sign()` functions themselves).
import { random, cipher, verifyHmac, generateSignKeyPair, sign, thumbprint } from '@exortek/crypto';

// A 6-digit OTP that will never render '000000'
const otp = random.pin(6);

// A webhook signature you can safely compare in a handler
const ok = verifyHmac(body, req.headers['x-signature'], WEBHOOK_SECRET);

// A cookie-safe encrypted, authenticated string
const key = await cipher.generateKey();
const token = cipher.encryptToString(JSON.stringify({ userId: 42 }), key);

// A 1-hour password-reset ticket — payload is private, expiry is unforgeable
const ticket = cipher.seal({ userId: 42, purpose: 'pw-reset' }, RESET_SECRET, {
  ttl: '1h',
});

// A JOSE-standard signature with an SPKI fingerprint as `kid`
const kp = await generateSignKeyPair('es256');
const sig = sign('claim=1', kp.privateKey, { algo: 'es256' });
const kid = thumbprint(kp.publicKey);
```

## Modules

Every module is available at the top level **and** via a subpath entry — pick the subpath for the smallest tree-shaken
bundle.

| Module                   | Purpose                           | Key exports                                                                                                                                                                                                                                                                |
| ------------------------ | --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`random`](https://auth.memet.dev/crypto/random) | CSPRNG helpers                    | `bytes` · `random.hex` / `.base64` / `.base64url` / `.base58` / `.crockford` · `alphanumeric` · `numeric` · `pin` · `code` · `serial` · `token` · `uuid4` / `uuid5` / `uuid7` · `ulid`                                                                                                           |
| [`hash`](https://auth.memet.dev/crypto/hash)     | digests, HMAC, KDFs               | `hash` · `hmac` · `compare` (timing-safe) · `verifyHmac` · `pbkdf2` · `hkdf` · `scrypt` · `signValue` / `unsignValue` · `fingerprint`                                                                                                                                      |
| [`cipher`](https://auth.memet.dev/crypto/cipher) | symmetric + asymmetric encryption | `generateKey` / `generateKeyPair` · `encryptSymmetric` / `decryptSymmetric` (AES-GCM/CBC, ChaCha20-Poly1305) · `encryptAsymmetric` / `decryptAsymmetric` (RSA-OAEP) · `encryptHybrid` · `deriveSharedSecret` (ECDH / X25519) · `encryptWithPassphrase` · `seal` / `unseal` |
| [`sign`](https://auth.memet.dev/crypto/sign)     | asymmetric signatures             | `sign` · `verify` · `generateSignKeyPair` · `thumbprint` — supports RS/PS/ES 256/384/512 and EdDSA                                                                                                                                                                         |
| [`encode`](https://auth.memet.dev/crypto/encode) | codec pairs                       | `base64url` · `base64` · `base32` · `base58` · `crockford` · `hex` — each with `encode` / `decode`                                                                                                                                                                         |
| [`binary`](https://auth.memet.dev/crypto/binary) | byte utilities                    | `concat` · `xor` · `wipe` · `equal`                                                                                                                                                                                                                                        |
| [errors](https://auth.memet.dev/crypto/errors) | typed error surface               | `CryptoError` + stable `ErrorCode` enum                                                                                                                                                                                                                                    |

## Import styles

Three styles, all supported, all tree-shakable.

```js
// 1. Named at the top level — most ergonomic
import { hmac, cipher, uuid4, seal } from '@exortek/crypto';

// 2. Named from a subpath — smallest bundle
import { uuid4 } from '@exortek/crypto/random';
import { hmac } from '@exortek/crypto/hash';
import { seal } from '@exortek/crypto/cipher';

// 3. Namespace — bulk / REPL / interactive
import { random, cipher } from '@exortek/crypto';
random.uuid4();
await cipher.generateKey();
```

## Naming

`hex`, `base64`, `base64url`, `crockford` and `base58` exist twice: as random generators and as codecs. The package root
does not export them as flat names.

```js
import { random, encode } from '@exortek/crypto';

random.base64url(32); // a random string
encode.base64url.decode(token); // the codec

import { base64url as randomBase64url } from '@exortek/crypto/random'; // the generator
import { base64url } from '@exortek/crypto/encode'; // the codec
```

## Choosing the digest

One option name selects the digest everywhere: `hash`. The older spellings still work as deprecated aliases and will be
removed in the next major. Passing `hash` and an alias with different values throws `INVALID_ARGUMENT`.

| Functions                                                  | Option | Deprecated alias | Default  | Output length option |
| ---------------------------------------------------------- | ------ | ---------------- | -------- | -------------------- |
| `hash`, `hmac`, `verifyHmac`, `fingerprint`                | `hash` | `algo`           | `sha256` | —                    |
| `signValue`, `unsignValue`                                 | `hash` | `algo`           | `sha256` | —                    |
| `pbkdf2`                                                   | `hash` | `digest`         | `sha512` | `keyLength`          |
| `encryptWithPassphrase`, `decryptWithPassphrase`           | `hash` | `kdf`            | `sha512` | —                    |
| `hkdf`                                                     | `hash` | —                | `sha256` | `length`             |
| `thumbprint`, `deriveSharedSecret`                         | `hash` | —                | `sha256` | —                    |
| `scrypt`                                                   | —      | —                | —        | `keyLength`          |

`options.algo` on `sign`, `verify` and the cipher functions names a signature or cipher algorithm, not a digest, and is
unchanged.

## Error handling

Every entry point throws `CryptoError` with a stable, machine-readable `code`. Branch on the code — never on the
message.

```js
import { CryptoError, ErrorCode, cipher } from '@exortek/crypto';

try {
  const { payload } = cipher.unseal(req.query.t, RESET_SECRET);
  await resetPassword(payload.userId);
} catch (err) {
  if (!(err instanceof CryptoError)) throw err;
  switch (err.code) {
    case ErrorCode.TOKEN_EXPIRED:
      return res.render('expired');
    case ErrorCode.TOKEN_TAMPERED:
      return res.status(404).end();
    case ErrorCode.TOKEN_MALFORMED:
      return res.status(400).end();
    default:
      throw err;
  }
}
```

Codes currently emitted:

| Code                    | When                                                                       |
| ----------------------- | -------------------------------------------------------------------------- |
| `INVALID_ARGUMENT`      | Type / range / shape validation on a function argument.                    |
| `UNSUPPORTED_ALGORITHM` | Algorithm name not in the module's whitelist.                              |
| `INVALID_KEY`           | `KeyObject` missing, wrong type, or unusable with the algorithm (RSA < 2048 bits included). |
| `INVALID_CIPHERTEXT`    | Ciphertext blob is malformed (truncated, bad framing).                     |
| `DECRYPT_FAILED`        | Authenticated decryption failed (wrong key, tag mismatch, tampered bytes). |
| `INVALID_ENCODING`      | Encoded input has characters outside the target alphabet, or (without `{ loose: true }`) is not the canonical spelling. |
| `TOKEN_MALFORMED`       | Sealed token's structure/framing is unparseable.                           |
| `TOKEN_TAMPERED`        | Sealed token failed authenticated decryption.                              |
| `TOKEN_EXPIRED`         | Sealed token's TTL has passed.                                             |

## Highlights

A few primitives that are hard to find elsewhere done well:

- **`verifyHmac(body, expected, secret)`** — Stripe / GitHub / Slack / Twilio / Vercel all sign webhooks with
  HMAC-SHA-256. This is a one-line, timing-safe verify.
- **`fingerprint(any)`** — canonical (RFC 8785) hash of any JSON-shaped value. Same content, different key order →
  same fingerprint. Use as a cache key, ETag, dedup key, idempotency key.
- **`signValue(value, secret) / unsignValue`** — the Express `cookie-signature` / Django `signing` primitive.
  `<value>.<mac>`, timing-safe. Refuses a secret under 16 bytes, so an unset `COOKIE_SECRET` fails loudly.
- **`cipher.seal(payload, secret, { ttl })`** — encrypted, authenticated, auto-expiring token. Payload is private
  (unlike a JWT), expiry is unforgeable. Password reset, email verification, magic-link tokens. Derived keys are
  cached (LRU, never the raw secret); `clearSealKeyCache()` drops them after a secret is retired.
- **`thumbprint(key)`** — SPKI fingerprint of any keypair. Not RFC 7638; for JOSE `kid` interop use `@exortek/jwk`
  `thumbprint`.
- **`random.pin(n)`, `random.code(pattern)`, `random.token(size, { prefix })`** — rejection-sampled uniform IDs.
  `pin(6)` never returns `'000000'`; `code('XXXX-XXXX')` fills a pattern. `token(32, { prefix: 'sk_live' })` gives a Stripe-style secret.

## Links

- **Source:** [github.com/ExorTek/auth](https://github.com/ExorTek/auth)
- **Issues & discussions:** [github.com/ExorTek/auth/issues](https://github.com/ExorTek/auth/issues)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)

## License

MIT © ExorTek — see [LICENSE](https://github.com/ExorTek/auth/blob/master/LICENSE).
