/**
 * ECDSA curve constants. Signatures are produced and checked with
 * `dsaEncoding: 'ieee-p1363'` (RFC 7515 §3.4), so no DER conversion is needed.
 */

/** Coordinate byte length per JWK curve. */
export const EC_COORD_BYTES = Object.freeze({
  'P-256': 32,
  'P-384': 48,
  'P-521': 66,
  secp256k1: 32,
});
