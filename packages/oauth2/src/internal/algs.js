/**
 * The asymmetric JWS algorithms accepted on a JWT signed by a client: client
 * assertions (RFC 7523), request objects (RFC 9101) and DPoP proofs
 * (RFC 9449 §4.2). No symmetric algorithm and no `none`.
 */
export const CLIENT_JWS_ALGS = new Set([
  'ES256',
  'ES384',
  'ES512',
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'EdDSA',
]);
