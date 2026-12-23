import crypto from 'node:crypto';
import { unsupportedAlgorithm } from '../internal/guards.js';
import { lookupOwn } from '@exortek/shared/lookup-own';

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
