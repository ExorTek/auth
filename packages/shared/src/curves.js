/**
 * Curve name mappings between JWK (`crv` member per RFC 7518 §6.2 and
 * RFC 8037 §2) and Node's `node:crypto` naming.
 *
 * EC curves (RFC 7518 §6.2.1.1) — "P-256", "P-384", "P-521".
 * OKP curves (RFC 8037 §2) — "Ed25519", "Ed448", "X25519", "X448".
 * The `secp256k1` curve is registered for JOSE by RFC 8812 (JWK crv value
 * "secp256k1", JWS alg "ES256K") and is included for Web3 / Bitcoin use
 * cases.
 *
 * These tables are pure data — no logic. They translate between two
 * naming worlds so callers never have to guess which spelling wins.
 */

/**
 * JWK `crv` → Node `namedCurve` for EC keys.
 * Node accepts either the RFC-friendly names (`prime256v1`) or the JWK
 * names (`P-256`) via {@link node:crypto.generateKeyPair}, but our own
 * generate/import path normalises through this table.
 */
export const EC_CURVES = Object.freeze({
  'P-256': 'prime256v1',
  'P-384': 'secp384r1',
  'P-521': 'secp521r1',
  secp256k1: 'secp256k1',
});

/** Inverse of {@link EC_CURVES}: Node curve → JWK `crv`. */
export const EC_CURVES_INVERSE = Object.freeze(
  Object.fromEntries(Object.entries(EC_CURVES).map(([jwk, node]) => [node, jwk])),
);

/**
 * OKP curves recognised by RFC 8037.
 * Node's `generateKeyPair('ed25519' | 'ed448' | 'x25519' | 'x448')`
 * uses lowercase; JWK uses the canonical mixed case shown here.
 */
export const OKP_CURVES = Object.freeze({
  Ed25519: 'ed25519',
  Ed448: 'ed448',
  X25519: 'x25519',
  X448: 'x448',
});

/** Inverse of {@link OKP_CURVES}: Node type → JWK `crv`. */
export const OKP_CURVES_INVERSE = Object.freeze(
  Object.fromEntries(Object.entries(OKP_CURVES).map(([jwk, node]) => [node, jwk])),
);

/**
 * Component byte length for each EC curve — the fixed size that `x`, `y`
 * (and private `d`) must decode to after base64url unpadding. Used by
 * {@link ../validate.js validate} to reject malformed coordinates.
 */
export const EC_COORD_BYTES = Object.freeze({
  'P-256': 32,
  'P-384': 48,
  'P-521': 66,
  secp256k1: 32,
});

/**
 * Public-key length for each OKP curve. Ed25519 / X25519 are 32 bytes;
 * Ed448 is 57, X448 is 56.
 */
export const OKP_KEY_BYTES = Object.freeze({
  Ed25519: 32,
  Ed448: 57,
  X25519: 32,
  X448: 56,
});

/**
 * The Ed25519 point encodings of small order (the identity, the points of
 * order 2, 4 and 8, and the non-canonical encodings of 0 and 1), with the
 * sign bit cleared — the table libsodium's `ge25519_has_small_order` checks.
 * For a public key on this list one fixed signature verifies every message,
 * and OpenSSL before 3.5 does not refuse such keys itself.
 */
const ED25519_SMALL_ORDER = Object.freeze(
  [
    '0000000000000000000000000000000000000000000000000000000000000000',
    '0100000000000000000000000000000000000000000000000000000000000000',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
  ].map(hex => Buffer.from(hex, 'hex')),
);

/**
 * `true` when `bytes` is a 32-byte Ed25519 public key of small order.
 *
 * @param {Uint8Array} bytes
 * @returns {boolean}
 */
export function isSmallOrderEd25519(bytes) {
  if (bytes.length !== 32) {
    return false;
  }
  return ED25519_SMALL_ORDER.some(point => {
    for (let i = 0; i < 31; i++) {
      if (point[i] !== bytes[i]) {
        return false;
      }
    }
    return point[31] === (bytes[31] & 0x7f);
  });
}
