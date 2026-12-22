/**
 * Checks shared by the two JWTs a client signs for this server: the client
 * assertion (RFC 7523) and the request object (RFC 9101). `label` names the
 * JWT in the error message and `code` is the wire error each endpoint answers.
 */
import { decode as jwtDecode } from '@exortek/jwt';
import { isNumber } from '@exortek/shared/predicates';

import { ServerError } from '../errors.js';

/** Longest remaining life accepted; the `jti` replay record lasts as long. */
export const MAX_CLIENT_JWT_LIFETIME_MS = 300_000; // 5 minutes

/**
 * Read the claims WITHOUT verifying the signature — only to find which client,
 * and therefore which key, to verify against.
 *
 * @param {string} jwt
 * @param {string} code
 * @param {string} label
 */
export function decodeClientJwt(jwt, code, label) {
  try {
    return jwtDecode(jwt);
  } catch {
    throw new ServerError(code, `${label} is not a well-formed JWT`);
  }
}

/**
 * Require `exp` and bound it: the JWT verifier enforces `exp` only when it is
 * present, and a far-future one would outlive the replay record.
 *
 * @param {Record<string, unknown>} payload  verified claims
 * @param {string} code
 * @param {string} label
 */
export function assertShortLived(payload, code, label) {
  if (!isNumber(payload.exp)) {
    throw new ServerError(code, `${label} must set exp`);
  }
  if (payload.exp * 1000 - Date.now() > MAX_CLIENT_JWT_LIFETIME_MS) {
    throw new ServerError(code, `${label} lifetime exceeds the accepted maximum`);
  }
}
