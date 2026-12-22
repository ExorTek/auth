import crypto from 'node:crypto';
import { CryptoError, ErrorCode } from '../errors.js';
import { unsupportedAlgorithm } from '../internal/guards.js';
import { lookupOwn } from '@exortek/shared/lookup-own';

const MIN_RSA_BITS = 2048;

/**
 * @typedef {'rs256' | 'rs384' | 'rs512'
 *         | 'ps256' | 'ps384' | 'ps512'
 *         | 'es256' | 'es384' | 'es512'
 *         | 'eddsa'} SignAlgorithm
 */

/**
 * Registry of supported asymmetric signature algorithms.
 *
 * The JOSE packages use a separate table with async descriptors,
 * `shared/src/algorithms.js`. It encodes the same padding and `dsaEncoding`
 * choices: change them together.
 *
 * Layout:
 * - `type` — Node keygen type family (`'rsa'` | `'ec'` | `'ed25519'`).
 * - `hash` — Message digest algorithm passed to `crypto.sign` / `crypto.verify`.
 *   `null` for Ed25519 (Ed25519 handles hashing internally).
 * - `padding` — RSA padding constant. Undefined for non-RSA.
 * - `modulusLength` / `namedCurve` — key generation parameters.
 *
 * The names follow the IANA JOSE / JWA registry (RS256/PS256/ES256/EdDSA)
 * so that JWT / JWS implementations built on top can pass the header
 * `alg` value straight through.
 */
export const SIGN = Object.freeze(
  /** @type {Record<SignAlgorithm, { type: 'rsa' | 'ec' | 'ed25519', hash: string | null, padding?: number, modulusLength?: number, namedCurve?: string }>} */ ({
    // RSASSA-PKCS1-v1_5
    rs256: { type: 'rsa', hash: 'sha256', padding: crypto.constants.RSA_PKCS1_PADDING, modulusLength: 2048 },
    rs384: { type: 'rsa', hash: 'sha384', padding: crypto.constants.RSA_PKCS1_PADDING, modulusLength: 2048 },
    rs512: { type: 'rsa', hash: 'sha512', padding: crypto.constants.RSA_PKCS1_PADDING, modulusLength: 2048 },
    // RSASSA-PSS
    ps256: { type: 'rsa', hash: 'sha256', padding: crypto.constants.RSA_PKCS1_PSS_PADDING, modulusLength: 2048 },
    ps384: { type: 'rsa', hash: 'sha384', padding: crypto.constants.RSA_PKCS1_PSS_PADDING, modulusLength: 2048 },
    ps512: { type: 'rsa', hash: 'sha512', padding: crypto.constants.RSA_PKCS1_PSS_PADDING, modulusLength: 2048 },
    // ECDSA
    es256: { type: 'ec', hash: 'sha256', namedCurve: 'prime256v1' },
    es384: { type: 'ec', hash: 'sha384', namedCurve: 'secp384r1' },
    es512: { type: 'ec', hash: 'sha512', namedCurve: 'secp521r1' },
    // EdDSA (Ed25519)
    eddsa: { type: 'ed25519', hash: null },
  }),
);

export const SIGN_ALGOS = /** @type {SignAlgorithm[]} */ (Object.keys(SIGN));

/**
 * Bind `options.algo` to the key: type, named curve and RSA modulus size.
 * Without this `algo` only picked a hash, so `eddsa` with an RSA key signed
 * RSA, `es256` accepted a P-384 key, and 512-bit RSA was fine — an "algorithm
 * allowlist" enforced by passing `algo` meant nothing.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {{ type: string, namedCurve?: string, padding?: number }} spec
 * @param {string} algo
 * @param {string} name
 */
export function assertKeyMatchesSpec(key, spec, algo, name) {
  const type = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails ?? {};
  const bad = (/** @type {string} */ why) => {
    throw new CryptoError(ErrorCode.INVALID_KEY, `${name} cannot be used with algo '${algo}': ${why}`);
  };
  if (spec.type === 'rsa') {
    // rsa-pss keys are restricted to PSS; they cannot do PKCS#1 v1.5.
    const pss = spec.padding === crypto.constants.RSA_PKCS1_PSS_PADDING;
    if (type !== 'rsa' && !(pss && type === 'rsa-pss')) {
      bad(`expected an RSA key, got ${type}`);
    }
    if ((details.modulusLength ?? 0) < MIN_RSA_BITS) {
      bad(`RSA modulus must be at least ${MIN_RSA_BITS} bits, got ${details.modulusLength}`);
    }
  } else if (spec.type === 'ec') {
    if (type !== 'ec' || details.namedCurve !== spec.namedCurve) {
      bad(`expected an EC key on curve ${spec.namedCurve}, got ${type === 'ec' ? details.namedCurve : type}`);
    }
  } else if (type !== spec.type) {
    bad(`expected an ${spec.type} key, got ${type}`);
  }
}

/**
 * Build the Node crypto key input for sign/verify.
 * - RSA-PSS: bake in RSA_PSS_SALTLEN_DIGEST so callers don't juggle constants.
 * - ECDSA:   force IEEE-P1363 (raw R||S) encoding — the JOSE / JWS format,
 *            not Node's default DER. Downstream JWT libraries expect this.
 * - Otherwise: pass the KeyObject through directly.
 *
 * @param {import('node:crypto').KeyObject} key
 * @param {{ type: string, padding?: number }} spec
 * @returns {import('node:crypto').KeyObject | import('node:crypto').SignKeyObjectInput}
 */
export function keyInput(key, spec) {
  if (spec.padding !== undefined) {
    return { key, padding: spec.padding, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST };
  }
  if (spec.type === 'ec') {
    return { key, dsaEncoding: 'ieee-p1363' };
  }
  return key;
}

/**
 * @param {{ algo?: string }} options
 */
export function resolveSpec(options) {
  const spec = lookupOwn(SIGN, options.algo);
  if (!spec) {
    throw unsupportedAlgorithm(
      `options.algo ${JSON.stringify(options.algo)} is not a supported signing algorithm. Expected one of: ${SIGN_ALGOS.join(', ')}. For symmetric MAC use hmac(); for signing use one of these JOSE algorithms.`,
    );
  }
  return spec;
}
