/**
 * What a key in a signing key set may be used for — shared by the local key
 * set and the remote resolver so the two never disagree.
 */

import { registry } from '@exortek/shared/jose-sig';
import { isArray } from '@exortek/shared/predicates';

/**
 * RFC 7517 §4.2 / §4.3: `use` must be `sig` and `key_ops` must include
 * `verify` when present.
 *
 * @param {Record<string, unknown>} jwk
 * @returns {boolean}
 */
export function isVerificationKey(jwk) {
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.key_ops !== undefined && !(isArray(jwk.key_ops) && jwk.key_ops.includes('verify'))) {
    return false;
  }
  return true;
}

// RFC 8037 §3.1: EdDSA signs with either Edwards curve. The registry has no
// curve for EdDSA because the key, not the alg, picks it.
const EDDSA_CURVES = Object.freeze(['Ed25519', 'Ed448']);

/**
 * @typedef {object} AlgKeySpec
 * @property {'RSA' | 'EC' | 'OKP'} kty
 * @property {readonly string[]} [curves]   allowed `crv` values, the first is the default
 */

/**
 * Asymmetric signing algs → the key type and curves they take, derived from
 * the shared JWS algorithm registry. HMAC algs are not in it: a key set
 * publishes public keys.
 *
 * @type {Readonly<Record<string, AlgKeySpec>>}
 */
export const ALG_KEYS = Object.freeze(
  Object.fromEntries(
    registry.SUPPORTED.map(alg => registry.lookup(alg))
      .filter(d => d.kty !== 'oct')
      .map(d => [
        d.alg,
        Object.freeze({
          kty: /** @type {'RSA' | 'EC' | 'OKP'} */ (d.kty),
          curves: d.curve ? Object.freeze([d.curve]) : d.family === 'EdDSA' ? EDDSA_CURVES : undefined,
        }),
      ]),
  ),
);
