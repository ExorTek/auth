/**
 * Checks shared by the two JWTs a client signs for this server: the client
 * assertion (RFC 7523) and the request object (RFC 9101). `label` names the
 * JWT in the error message and `code` is the wire error each endpoint answers.
 * Verification is split in two steps because a failure before the signature is
 * proven must answer uniformly, while later failures may name their reason.
 */
import { decode as jwtDecode, verify as jwtVerify } from '@exortek/jwt';
import { isArray, isNonEmptyString, isNumber } from '@exortek/shared/predicates';

import { ServerError } from '../errors.js';
import { clientJtiKey } from './replay.js';

/** Longest remaining life accepted; the `jti` replay record lasts as long. */
const MAX_CLIENT_JWT_LIFETIME_MS = 300_000; // 5 minutes
/** Clock skew tolerated on `iat`. */
const MAX_IAT_SKEW_SEC = 60;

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
 * Verify the signature of a client-signed JWT. `aud` MUST be the issuer
 * identifier (the audience-injection mitigation).
 *
 * @param {string} jwt
 * @param {object} options
 * @param {Record<string, any>} options.config
 * @param {string} options.alg    already checked against the caller's allowlist
 * @param {() => unknown} options.keys   key material; a failure here goes to `onFailure`
 * @param {(err: unknown) => Error} options.onFailure   the error to throw instead
 * @returns {Promise<Record<string, any>>} the verified claims
 */
export async function verifyClientSignature(jwt, { config, alg, keys, onFailure }) {
  try {
    const keyish = /** @type {any} */ (await keys());
    // `exp` is required and bounded by boundClientJwt with its own message
    return (await jwtVerify(jwt, keyish, { alg: [alg], audience: config.issuer, requireExp: false })).payload;
  } catch (err) {
    throw onFailure(err);
  }
}

/**
 * Require `exp` and bound it (the JWT verifier enforces `exp` only when it is
 * present, and a far-future one would outlive the replay record), require the
 * issuer as the only audience (a JWT that also names another authorization
 * server could be replayed here by it; RFC 7523bis, FAPI 2.0) and an `iat`
 * that is not in the future, then return
 * the function that spends the `jti`. Client assertions and request objects
 * share one namespace and key: both are JWTs signed by the client, so one
 * `jti` is good for one of them, once, per client.
 *
 * @param {Record<string, unknown>} payload  verified claims
 * @param {object} options
 * @param {Record<string, any>} options.config
 * @param {string} options.clientId   scopes the replay key
 * @param {string} options.code
 * @param {string} options.label
 * @param {string} [options.missingJtiMessage]  set when `jti` is required
 * @returns {() => Promise<void>} refuses a reused `jti`
 */
export function boundClientJwt(payload, { config, clientId, code, label, missingJtiMessage }) {
  if (!isNumber(payload.exp)) {
    throw new ServerError(code, `${label} must set exp`);
  }
  if (payload.exp * 1000 - Date.now() > MAX_CLIENT_JWT_LIFETIME_MS) {
    throw new ServerError(code, `${label} lifetime exceeds the accepted maximum`);
  }
  const aud = payload.aud;
  if (aud !== config.issuer && !(isArray(aud) && aud.length === 1 && aud[0] === config.issuer)) {
    throw new ServerError(code, `${label} aud must be the issuer identifier alone`);
  }
  if (isNumber(payload.iat) && payload.iat > Date.now() / 1000 + MAX_IAT_SKEW_SEC) {
    throw new ServerError(code, `${label} iat is in the future`);
  }
  const jti = payload.jti;
  if (missingJtiMessage !== undefined && !isNonEmptyString(jti)) {
    throw new ServerError(code, missingJtiMessage);
  }
  return async () => {
    if (
      isNonEmptyString(jti) &&
      (await config.replay.seen('assertion', clientJtiKey(clientId, jti), MAX_CLIENT_JWT_LIFETIME_MS, clientId))
    ) {
      throw new ServerError(code, `${label} jti has already been used (replay)`);
    }
  };
}
