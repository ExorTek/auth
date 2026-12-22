/**
 * Signing / verification algorithm primitive factories + a small
 * `createRegistry` helper. Consumers curate their own `TABLE` from
 * these factories so different packages (jwt / jws / jwks / jwe) can
 * ship different algorithm subsets — one can drop `ES512` or add
 * `EdDSA-Ed448` without touching the shared file.
 *
 * `@exortek/crypto` keeps its own sync table (`crypto/src/sign/algorithms.js`)
 * with the same padding and `dsaEncoding` choices: change them together.
 *
 * Covered specs:
 *
 *   - HMAC (RFC 7518 §3.2) — `hmac(alg, hash)`
 *   - RSA PKCS#1 v1.5 (§3.3) — `rsaPkcs1(alg, hash)`
 *   - RSA-PSS (§3.5) — `rsaPss(alg, hash)`
 *   - ECDSA (§3.4 + RFC 8812 for secp256k1) — `ecdsa(alg, hash, curve)`
 *   - EdDSA (RFC 8037) — `eddsa()`
 *
 * `alg: 'none'` is deliberately NOT a factory. Every consumer surfaces
 * its own `ALGORITHM_NONE_FORBIDDEN` error code in its sign / verify
 * fast-path — the shared layer never has to think about it.
 *
 * @example
 *   // jwt/internal/algorithms.js
 *   import { hmac, rsaPkcs1, rsaPss, ecdsa, eddsa, createRegistry } from
 *     '@exortek/shared/algorithms';
 *   import { JwtError, ErrorCode } from './errors.js';
 *
 *   const registry = createRegistry({
 *     HS256:  hmac('HS256', 'sha256'),
 *     HS384:  hmac('HS384', 'sha384'),
 *     HS512:  hmac('HS512', 'sha512'),
 *     RS256:  rsaPkcs1('RS256', 'sha256'),
 *     ES256:  ecdsa('ES256', 'sha256', 'P-256'),
 *     EdDSA:  eddsa(),
 *   });
 *
 *   export const SUPPORTED = registry.SUPPORTED;
 *   export function lookup(alg) {
 *     try { return registry.lookup(alg); }
 *     catch (e) { throw new JwtError(ErrorCode.UNSUPPORTED_ALGORITHM, e.message); }
 *   }
 */

import { constants, createHmac, sign as nodeSign, verify as nodeVerify } from 'node:crypto';

import { EC_COORD_BYTES } from './curves.js';
import { lookupOwn } from './lookup-own.js';
import { timingSafeEqual } from './timing-safe.js';

/** HMAC minimum secret sizes per RFC 7518 §3.2 — key must be ≥ hash output. */
const HMAC_MIN_BYTES = { HS256: 32, HS384: 48, HS512: 64 };

/**
 * @typedef {'HMAC' | 'RSA' | 'RSA-PSS' | 'ECDSA' | 'EdDSA'} Family
 *
 * @typedef {Object} AlgDescriptor
 * @property {string} alg
 * @property {Family} family
 * @property {string} [hash]                    Node digest name (`sha256` etc). EdDSA has none.
 * @property {'oct' | 'RSA' | 'EC' | 'OKP'} kty  Expected JWK `kty`.
 * @property {string} [curve]                    For ECDSA — expected JWK `crv`.
 * @property {number} [hmacMinBytes]             For HMAC — RFC 7518 §3.2 minimum.
 * @property {number} [rsaSaltLength]            For RSA-PSS — matches hash output size.
 * @property {(key: import('node:crypto').KeyObject, message: Buffer) => Promise<Buffer>} sign
 * @property {(key: import('node:crypto').KeyObject, message: Buffer, signature: Buffer) => Promise<boolean>} verify
 */

/**
 * node:crypto verify that treats a key it cannot use for the algorithm
 * (an X25519 key under EdDSA, an RSA key under ES256) as a signature that
 * does not verify, so an attacker-chosen `kid` never surfaces a raw
 * OpenSSL error.
 *
 * @param {[hash: string | null, data: Buffer, key: any, signature: Buffer]} args
 * @returns {Promise<boolean>}
 */
async function safeVerify(...args) {
  try {
    return nodeVerify(...args);
  } catch {
    return false;
  }
}

/**
 * Build a lookup registry over a caller-curated algorithm set.
 *
 * @param {Record<string, AlgDescriptor>} table
 * @returns {{ SUPPORTED: readonly string[], lookup(alg: string): AlgDescriptor }}
 */
export function createRegistry(table) {
  const frozen = Object.freeze({ ...table });
  const supported = Object.freeze(Object.keys(frozen));
  return {
    SUPPORTED: supported,
    lookup(alg) {
      const entry = lookupOwn(frozen, alg);
      if (!entry) {
        throw new Error(
          `algorithms.lookup: unsupported alg ${JSON.stringify(alg)}. Supported: ${supported.join(', ')}`,
        );
      }
      return entry;
    },
  };
}

/**
 * HMAC entry factory.
 *
 * @param {string} alg   e.g. `'HS256'`
 * @param {string} hash  Node digest name — `'sha256' | 'sha384' | 'sha512'`
 * @returns {AlgDescriptor}
 */
export function hmac(alg, hash) {
  return {
    alg,
    family: 'HMAC',
    hash,
    kty: 'oct',
    hmacMinBytes: HMAC_MIN_BYTES[/** @type {keyof typeof HMAC_MIN_BYTES} */ (alg)],
    // createHmac takes the secret KeyObject directly — exporting its bytes
    // on every call is a copy (and a key-material allocation) for nothing.
    async sign(key, message) {
      return createHmac(hash, key).update(message).digest();
    },
    async verify(key, message, signature) {
      const expected = createHmac(hash, key).update(message).digest();
      return timingSafeEqual(signature, expected);
    },
  };
}

/**
 * RSA PKCS#1 v1.5 entry factory (RS256/384/512).
 *
 * @param {string} alg
 * @param {string} hash
 * @returns {AlgDescriptor}
 */
export function rsaPkcs1(alg, hash) {
  return {
    alg,
    family: 'RSA',
    hash,
    kty: 'RSA',
    async sign(key, message) {
      return nodeSign(hash, message, { key, padding: constants.RSA_PKCS1_PADDING });
    },
    async verify(key, message, signature) {
      return safeVerify(hash, message, { key, padding: constants.RSA_PKCS1_PADDING }, signature);
    },
  };
}

/**
 * RSA-PSS entry factory (PS256/384/512). Salt length matches the hash
 * output size (RFC 7518 §3.5).
 *
 * @param {string} alg
 * @param {string} hash
 * @returns {AlgDescriptor}
 */
export function rsaPss(alg, hash) {
  const saltLength = /^sha(\d+)$/.exec(hash)?.[1];
  const rsaSaltLength = saltLength ? Number(saltLength) / 8 : 32;
  return {
    alg,
    family: 'RSA-PSS',
    hash,
    kty: 'RSA',
    rsaSaltLength,
    async sign(key, message) {
      return nodeSign(hash, message, {
        key,
        padding: constants.RSA_PKCS1_PSS_PADDING,
        saltLength: rsaSaltLength,
      });
    },
    async verify(key, message, signature) {
      return safeVerify(
        hash,
        message,
        { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: rsaSaltLength },
        signature,
      );
    },
  };
}

/**
 * ECDSA entry factory. Wire signature is raw R‖S per RFC 7515 §3.4, which
 * is exactly node:crypto's `dsaEncoding: 'ieee-p1363'` — no DER round trip.
 *
 * @param {string} alg
 * @param {string} hash
 * @param {string} curve  JWK `crv` value — `'P-256' | 'P-384' | 'P-521' | 'secp256k1'`
 * @returns {AlgDescriptor}
 */
export function ecdsa(alg, hash, curve) {
  const size = EC_COORD_BYTES[/** @type {keyof typeof EC_COORD_BYTES} */ (curve)];
  return {
    alg,
    family: 'ECDSA',
    hash,
    kty: 'EC',
    curve,
    async sign(key, message) {
      return nodeSign(hash, message, { key, dsaEncoding: 'ieee-p1363' });
    },
    async verify(key, message, signature) {
      if (signature.length !== size * 2) {
        return false;
      }
      return safeVerify(hash, message, { key, dsaEncoding: 'ieee-p1363' }, signature);
    },
  };
}

/**
 * EdDSA entry factory (RFC 8037). No hash parameter — Ed25519 / Ed448
 * mix the message in via their own PRF (SHA-512 / SHAKE256).
 *
 * @returns {AlgDescriptor}
 */
export function eddsa() {
  return {
    alg: 'EdDSA',
    family: 'EdDSA',
    kty: 'OKP',
    async sign(key, message) {
      return nodeSign(null, message, key);
    },
    async verify(key, message, signature) {
      return safeVerify(null, message, key, signature);
    },
  };
}
