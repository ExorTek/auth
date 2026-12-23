/**
 * COSE Key Map ↔ Node `KeyObject`, plus the small algorithm table
 * WebAuthn actually uses.
 *
 * Reference: RFC 8152 §7 (COSE common labels) + §13 (key type
 * parameters); RFC 8230 §4 (RSA COSE parameters).
 *
 * WebAuthn credential public keys arrive as CBOR-decoded `Map`s
 * (integer keys) — see `../cbor/decode.js`. We convert into a JWK
 * (RFC 7517 shape) and hand it to `crypto.createPublicKey({ key, format: 'jwk' })`.
 * Node handles the ASN.1 export from there.
 */

import { createPublicKey, createVerify, verify as verifyRaw } from 'node:crypto';
import * as base64url from '../internal/base64url.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { EC_COORD_BYTES } from '@exortek/shared/curves';
import { invalidArgument } from '../internal/guards.js';

// COSE common labels (RFC 8152 §7.1)
export const COSE_LABEL = /** @type {const} */ ({
  KTY: 1,
  ALG: 3,
});

export const COSE_KTY = /** @type {const} */ ({
  OKP: 1,
  EC2: 2,
  RSA: 3,
});

// EC2 parameters (RFC 8152 §13.1)
export const COSE_EC2 = /** @type {const} */ ({
  CRV: -1,
  X: -2,
  Y: -3,
});

// OKP parameters (RFC 8152 §13.2)
const OKP = /** @type {const} */ ({
  CRV: -1,
  X: -2,
});

// RSA parameters (RFC 8230 §4)
export const COSE_RSA = /** @type {const} */ ({
  N: -1,
  E: -2,
});

// Minimum acceptable RSA modulus size (in bytes). FIDO2 and every
// modern WebAuthn platform require at least 2048 bits; anything
// smaller is a red flag we reject at import time so a malformed or
// downgrade-attack COSE key never reaches Node's JWK importer.
export const MIN_RSA_MODULUS_BYTES = 256;
// 8192 bits. Larger moduli exist in no authenticator and make every
// signature check needlessly expensive.
const MAX_RSA_MODULUS_BYTES = 1024;

// EC curves (RFC 8152 §13.1)
export const EC_CURVE = /** @type {const} */ ({
  1: 'P-256',
  2: 'P-384',
  3: 'P-521',
});

// OKP curves (RFC 8152 §13.2)
const OKP_CURVE = /** @type {const} */ ({
  4: 'X25519',
  5: 'X448',
  6: 'Ed25519',
  7: 'Ed448',
});

/**
 * @typedef {object} CoseAlgorithm
 * @property {string} name
 * @property {number} kty
 * @property {string | null} hash
 * @property {string | null} nodeAlgorithm
 * @property {string} [curve]
 * @property {import('node:crypto').SigningOptions} verifyOptions
 */

/**
 * COSE algorithm identifiers WebAuthn implementations actually use.
 * Anything outside this table is rejected at import time — a
 * silently-accepted RS1 (SHA-1 with RSA) would be a real risk.
 *
 * Keyed by COSE alg id. Each entry carries:
 *   - `name`: human label for error messages
 *   - `nodeAlgorithm`: string for `crypto.verify(algorithm, ...)`;
 *      `null` means "no digest string, use the key alone" (Ed*).
 *   - `kty`: COSE key type the algorithm is defined over.
 *   - `hash`: `createHash` digest name; `null` for Ed*.
 *   - `verifyOptions`: extras to spread into `crypto.verify` call
 *      site (PSS padding / saltLength, ECDSA DER encoding).
 */
export const ALGORITHMS = Object.freeze(
  /** @type {Record<string, CoseAlgorithm>} */ ({
    // Elliptic curve — signatures are ASN.1 DER encoded per COSE §8.1.
    '-7': {
      name: 'ES256',
      kty: COSE_KTY.EC2,
      hash: 'sha256',
      nodeAlgorithm: 'SHA256',
      curve: 'P-256',
      verifyOptions: { dsaEncoding: 'der' },
    },
    '-35': {
      name: 'ES384',
      kty: COSE_KTY.EC2,
      hash: 'sha384',
      nodeAlgorithm: 'SHA384',
      curve: 'P-384',
      verifyOptions: { dsaEncoding: 'der' },
    },
    '-36': {
      name: 'ES512',
      kty: COSE_KTY.EC2,
      hash: 'sha512',
      nodeAlgorithm: 'SHA512',
      curve: 'P-521',
      verifyOptions: { dsaEncoding: 'der' },
    },

    // Edwards-curve — Ed25519 / Ed448 verify without a separate digest.
    '-8': { name: 'EdDSA', kty: COSE_KTY.OKP, hash: null, nodeAlgorithm: null, curve: 'Ed25519', verifyOptions: {} },

    // Fully-specified ids (RFC 9864): the curve is part of the algorithm.
    '-9': {
      name: 'ESP256',
      kty: COSE_KTY.EC2,
      hash: 'sha256',
      nodeAlgorithm: 'SHA256',
      curve: 'P-256',
      verifyOptions: { dsaEncoding: 'der' },
    },
    '-19': { name: 'Ed25519', kty: COSE_KTY.OKP, hash: null, nodeAlgorithm: null, curve: 'Ed25519', verifyOptions: {} },
    '-53': { name: 'Ed448', kty: COSE_KTY.OKP, hash: null, nodeAlgorithm: null, curve: 'Ed448', verifyOptions: {} },

    // RSA PKCS#1 v1.5 — RS256 is the WebAuthn common case for Windows Hello / TPM.
    '-257': { name: 'RS256', kty: COSE_KTY.RSA, hash: 'sha256', nodeAlgorithm: 'RSA-SHA256', verifyOptions: {} },
    '-258': { name: 'RS384', kty: COSE_KTY.RSA, hash: 'sha384', nodeAlgorithm: 'RSA-SHA384', verifyOptions: {} },
    '-259': { name: 'RS512', kty: COSE_KTY.RSA, hash: 'sha512', nodeAlgorithm: 'RSA-SHA512', verifyOptions: {} },

    // RSASSA-PSS — same digest, PSS padding, salt length = hash length
    // (RFC 8230 §3 requires the salt length to equal the hash length).
    '-37': {
      name: 'PS256',
      kty: COSE_KTY.RSA,
      hash: 'sha256',
      nodeAlgorithm: 'SHA256',
      verifyOptions: { padding: 6 /* RSA_PKCS1_PSS_PADDING */, saltLength: 32 },
    },
    '-38': {
      name: 'PS384',
      kty: COSE_KTY.RSA,
      hash: 'sha384',
      nodeAlgorithm: 'SHA384',
      verifyOptions: { padding: 6, saltLength: 48 },
    },
    '-39': {
      name: 'PS512',
      kty: COSE_KTY.RSA,
      hash: 'sha512',
      nodeAlgorithm: 'SHA512',
      verifyOptions: { padding: 6, saltLength: 64 },
    },
  }),
);

/**
 * Default supportedAlgorithms list used by `registration.begin` and
 * enforced by `finish` when the caller doesn't override — the set
 * every reasonable authenticator in 2026 implements.
 */
export const DEFAULT_SUPPORTED_ALGORITHMS = Object.freeze([-8, -7, -257]);

/**
 * Convert a Node `Buffer`/`Uint8Array` to a base64url string using
 * the shared base64url codec.
 *
 * @param {Uint8Array} bytes
 */
function b64u(bytes) {
  return base64url.encode(bytes);
}

/**
 * Import a COSE Key Map (as returned by our CBOR decoder) into a
 * Node `KeyObject`.
 *
 * @param {Map<number, unknown>} coseKey
 * @returns {{
 *   algorithm: number,
 *   name: string,
 *   publicKey: import('node:crypto').KeyObject,
 *   jwk: Record<string, unknown>,
 * }}
 */
export function importCoseKey(coseKey) {
  if (!(coseKey instanceof Map)) {
    throw invalidArgument('cose: expected a Map (decoded COSE Key)');
  }

  const kty = coseKey.get(COSE_LABEL.KTY);
  const alg = coseKey.get(COSE_LABEL.ALG);

  if (typeof alg !== 'number') {
    throw invalidArgument('cose: missing or non-integer alg (label 3)');
  }
  const params = ALGORITHMS[String(alg)];
  if (!params) {
    throw new PasskeyError(ErrorCode.UNSUPPORTED_ALGORITHM, `cose: unsupported algorithm ${alg}`);
  }

  // The key type must be the one the algorithm is defined over — an RSA
  // key declared as ES256 would otherwise verify RSA signatures under an
  // ECDSA label (Node picks the scheme from the key, not the alg).
  if ((kty === COSE_KTY.EC2 || kty === COSE_KTY.OKP || kty === COSE_KTY.RSA) && kty !== params.kty) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose: kty ${String(kty)} does not match algorithm ${params.name}`,
    );
  }

  let jwk;
  if (kty === COSE_KTY.EC2) {
    jwk = ec2ToJwk(coseKey, params);
  } else if (kty === COSE_KTY.OKP) {
    jwk = okpToJwk(coseKey, params);
  } else if (kty === COSE_KTY.RSA) {
    jwk = rsaToJwk(coseKey);
  } else {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose: unsupported kty ${String(kty)} (want 1=OKP, 2=EC2, 3=RSA)`,
    );
  }

  // Node's JWK importer performs its own parameter checks — a
  // mismatched curve / short coordinate throws here rather than at
  // verify-time.
  const publicKey = createPublicKey({ key: jwk, format: 'jwk' });

  return { algorithm: alg, name: params.name, publicKey, jwk };
}

/**
 * @param {Map<any, any>} coseKey
 * @param {CoseAlgorithm} params
 */
function ec2ToJwk(coseKey, params) {
  const crvId = coseKey.get(COSE_EC2.CRV);
  const crv = EC_CURVE[/** @type {keyof typeof EC_CURVE} */ (crvId)];
  if (!crv) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, `cose EC2: unsupported curve ${String(crvId)}`);
  }
  if (params.curve && params.curve !== crv) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose EC2: curve ${crv} does not match algorithm ${params.name} (expects ${params.curve})`,
    );
  }
  const x = coseKey.get(COSE_EC2.X);
  const y = coseKey.get(COSE_EC2.Y);
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      'cose EC2: x and y must be byte strings (compressed points not supported)',
    );
  }
  const size = EC_COORD_BYTES[crv];
  if (x.byteLength !== size || y.byteLength !== size) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, `cose EC2: ${crv} coordinates must be ${size} bytes each`);
  }
  return { kty: 'EC', crv, x: b64u(x), y: b64u(y) };
}

/**
 * @param {Map<any, any>} coseKey
 * @param {CoseAlgorithm} params
 */
function okpToJwk(coseKey, params) {
  const crvId = coseKey.get(OKP.CRV);
  const crv = OKP_CURVE[/** @type {keyof typeof OKP_CURVE} */ (crvId)];
  if (!crv) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, `cose OKP: unsupported curve ${String(crvId)}`);
  }
  // Only signature curves land in WebAuthn credential keys.
  if (crv !== 'Ed25519' && crv !== 'Ed448') {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, `cose OKP: curve ${crv} is not a signature curve`);
  }
  if (params.curve && params.curve !== crv) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose OKP: curve ${crv} does not match algorithm ${params.name} (expects ${params.curve})`,
    );
  }
  const x = coseKey.get(OKP.X);
  if (!(x instanceof Uint8Array)) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, 'cose OKP: x must be a byte string');
  }
  // Ed25519 = 32 bytes; Ed448 = 57 bytes.
  const expected = crv === 'Ed25519' ? 32 : 57;
  if (x.byteLength !== expected) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, `cose OKP: ${crv} public key must be ${expected} bytes`);
  }
  return { kty: 'OKP', crv, x: b64u(x) };
}

/** @param {Uint8Array} bytes */
function stripLeadingZeros(bytes) {
  let start = 0;
  while (start < bytes.byteLength - 1 && bytes[start] === 0) {
    start += 1;
  }
  return bytes.subarray(start);
}

/** @param {Map<any, any>} coseKey */
function rsaToJwk(coseKey) {
  const n = coseKey.get(COSE_RSA.N);
  const e = coseKey.get(COSE_RSA.E);
  if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array)) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, 'cose RSA: n and e must be byte strings');
  }
  // Strip zero padding first: a 1024-bit modulus left-padded to 256 bytes
  // must not pass for a 2048-bit key.
  const modulus = stripLeadingZeros(n);
  const exponent = stripLeadingZeros(e);
  if (modulus.byteLength < MIN_RSA_MODULUS_BYTES) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose RSA: modulus is ${modulus.byteLength * 8} bits, minimum ${MIN_RSA_MODULUS_BYTES * 8}`,
    );
  }
  if (modulus.byteLength > MAX_RSA_MODULUS_BYTES) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `cose RSA: modulus is over ${MAX_RSA_MODULUS_BYTES * 8} bits`,
    );
  }
  // The exponent is attacker-sized (only the CBOR limit bounds it) and is
  // read again on every login: cap it before any per-byte work. A wider
  // exponent also makes each signature check far slower.
  if (exponent.byteLength > 4) {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, 'cose RSA: public exponent is wider than 32 bits');
  }
  // e = 1 makes verification trivial and e = 3 invites signature-forgery
  // attacks on lax verifiers; authenticators use 65537. An even exponent
  // is never a valid RSA public exponent.
  let exponentValue = 0;
  for (const byte of exponent) {
    exponentValue = exponentValue * 256 + byte;
  }
  if (exponentValue < 65537 || exponentValue % 2 === 0) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      'cose RSA: public exponent must be odd and at least 65537',
    );
  }
  // WebAuthn RSA keys are unsigned big-endian integers; JWK wants them
  // without a leading zero pad.
  return { kty: 'RSA', n: b64u(modulus), e: b64u(exponent) };
}

const NODE_CURVES = Object.freeze({ 'P-256': 'prime256v1', 'P-384': 'secp384r1', 'P-521': 'secp521r1' });

/**
 * Check that a public `KeyObject` can verify under the given COSE algorithm:
 * right key kind, right curve. Node picks the signature scheme from the key,
 * not from the digest name, so without this an ECDSA signature passes as
 * "RS256", and a mismatch can surface as a raw OpenSSL error.
 *
 * RS256 / RS384 / RS512 (PKCS#1 v1.5) take an `rsa` key only; PS256 /
 * PS384 / PS512 take `rsa` or `rsa-pss`.
 *
 * @param {import('node:crypto').KeyObject} publicKey
 * @param {number} algId
 */
export function assertKeyMatchesAlgorithm(publicKey, algId) {
  const params = algorithmForId(algId);
  if (typeof publicKey?.type !== 'string' || publicKey.type !== 'public') {
    throw new PasskeyError(ErrorCode.PUBLIC_KEY_UNSUPPORTED, 'cose: credential key must be a public KeyObject');
  }
  const type = publicKey.asymmetricKeyType;
  const mismatch = () =>
    new PasskeyError(
      ErrorCode.UNSUPPORTED_ALGORITHM,
      `cose: algorithm ${params.name} (${algId}) does not match the credential key (${type}${
        publicKey.asymmetricKeyDetails?.namedCurve ? ` ${publicKey.asymmetricKeyDetails.namedCurve}` : ''
      })`,
    );
  if (params.kty === COSE_KTY.OKP) {
    if (type !== params.curve?.toLowerCase()) {
      throw mismatch();
    }
  } else if (params.curve) {
    if (
      type !== 'ec' ||
      publicKey.asymmetricKeyDetails?.namedCurve !== NODE_CURVES[/** @type {keyof typeof NODE_CURVES} */ (params.curve)]
    ) {
      throw mismatch();
    }
  } else if (type !== 'rsa' && !(type === 'rsa-pss' && params.verifyOptions.padding !== undefined)) {
    throw mismatch();
  }
}

/**
 * Look up the algorithm parameters for a COSE alg id. Throws if the
 * id is not in the supported table.
 *
 * @param {number} algId
 */
export function algorithmForId(algId) {
  const params = ALGORITHMS[String(algId)];
  if (!params) {
    throw new PasskeyError(ErrorCode.UNSUPPORTED_ALGORITHM, `cose: unsupported algorithm ${algId}`);
  }
  return params;
}

/**
 * Verify a WebAuthn signature (ECDSA signatures are ASN.1 DER) with the
 * parameters of one {@link ALGORITHMS} entry.
 *
 * @param {import('node:crypto').KeyObject} publicKey
 * @param {ReturnType<typeof algorithmForId>} algParams
 * @param {Uint8Array} data
 * @param {Uint8Array} signature
 * @returns {boolean}
 */
export function verifyCoseSignature(publicKey, algParams, data, signature) {
  if (algParams.nodeAlgorithm === null) {
    // Ed25519 / Ed448 — no digest string, verify directly.
    return verifyRaw(null, data, publicKey, signature);
  }
  const v = createVerify(algParams.nodeAlgorithm);
  v.update(data);
  return v.verify({ key: publicKey, ...algParams.verifyOptions }, signature);
}
