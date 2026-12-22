/**
 * `@exortek/crypto` — zero-dependency cryptographic primitives built on `node:crypto`.
 *
 * Top-level entry that re-exports every module of the package. Consumers can
 * either pull the whole surface at once:
 *
 * ```js
 * import { hash, cipher, random, encode, CryptoError } from '@exortek/crypto'
 * ```
 *
 * or import only what they need through subpath entries for tighter bundles:
 *
 * ```js
 * import { hash }     from '@exortek/crypto/hash'
 * import { cipher }   from '@exortek/crypto/cipher'
 * import { random }   from '@exortek/crypto/random'
 * import { base64url } from '@exortek/crypto/encode'
 * ```
 *
 * Modules:
 *   - {@link ./random/index.js random}: `bytes`, `alphanumeric`, `numeric`,
 *     `pin`, `code`, `serial`, `token`, `uuid4` / `uuid5` / `uuid7`, `isUUID`,
 *     `ulid`, `isULID`; plus `random.hex` / `base64` / `base64url` /
 *     `crockford` / `base58`.
 *   - {@link ./hash/index.js hash}: `hash`, `hmac`, `compare` (timing-safe),
 *     `verifyHmac`, `pbkdf2`, `hkdf`, `scrypt`, `signValue` / `unsignValue`,
 *     `fingerprint`.
 *   - {@link ./cipher/index.js cipher}: symmetric (AES-GCM/CBC, ChaCha20),
 *     asymmetric (RSA-OAEP), hybrid, passphrase, ECDH/X25519 key agreement,
 *     `seal` / `unseal`.
 *   - {@link ./sign/index.js sign}: `sign`, `verify`, `generateSignKeyPair`,
 *     `thumbprint`, `signatures`.
 *   - {@link ./encode/index.js encode}: `base64url`, `base64`, `base32`,
 *     `base58`, `crockford`, `hex`, each with `encode` / `decode`.
 *   - {@link ./binary/index.js binary}: `concat`, `xor`, `wipe`, `equal`.
 *   - {@link ./errors.js errors}: `CryptoError` + stable `ErrorCode` enum.
 *
 * Naming: at this root, `hex`, `base64`, `base64url`, `crockford` and `base58`
 * are not flat names. The generators are `random.<name>()`, the codecs
 * `encode.<name>`.
 */

// Listed by hand: `export *` would bring the five generators that share a name
// with a codec.
export {
  random,
  bytes,
  alphanumeric,
  numeric,
  pin,
  code,
  serial,
  uuid4,
  uuid7,
  uuid5,
  isUUID,
  ulid,
  isULID,
  token,
  TOKEN_ENCODINGS,
  NAMESPACE_DNS,
  NAMESPACE_URL,
  NAMESPACE_OID,
  NAMESPACE_X500,
} from './random/index.js';
export * from './hash/index.js';
export * from './cipher/index.js';
export * from './sign/index.js';
export * from './errors.js';
export * as encode from './encode/index.js';
export * as binary from './binary/index.js';
