/**
 * OIDC `id_token` signer (OpenID Connect Core §2). Distinct from the
 * access-token issuer strategy on purpose: an id_token is ALWAYS a signed
 * JWS regardless of whether access tokens are JWT or PASETO, so it can't
 * ride on {@link import('./jwt.js').jwtIssuer} / `pasetoIssuer`. This is a
 * thin, dedicated signer the server reaches for only when a request was
 * granted the `openid` scope.
 *
 * Standard claims are set here (`iss` / `sub` / `aud` / `iat` / `exp`),
 * plus the OIDC-specific `nonce`, `auth_time`, and `at_hash` when the
 * inputs are present. `at_hash` is computed with the same rule the RP side
 * verifies it by ({@link import('../../internal/id-token.js').tokenHash}).
 */
import { sign } from '@exortek/jwt';
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isFunction, isNonEmptyString, isNullish, isNumber, isObject } from '@exortek/shared/predicates';

import { requireNonEmptyString, invalidArgument } from '../../internal/guards.js';
import { tokenHash } from '../../internal/id-token.js';

const DEFAULT_EXPIRES_IN = '10m';

// An id_token is verified by relying parties that hold only the public JWKS,
// so it is always signed asymmetrically; a shared HMAC secret would have to
// be handed to every client (OIDC Core §10.1) and never fits.
const ASYMMETRIC_ALGS = Object.freeze([
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'ES256K',
  'EdDSA',
]);

/**
 * @typedef {Object} IdTokenSignerConfig
 * @property {import('node:crypto').KeyObject | string | Uint8Array} signingKey  private (asymmetric) signing key
 * @property {string} alg                    JWS alg, e.g. `'RS256'` / `'ES256'` / `'EdDSA'` (never `none`/HS*)
 * @property {string} [kid]                  `kid` header so a client picks the right JWKS key
 * @property {string | number} [expiresIn]   id_token lifetime (default `'10m'`)
 */

/**
 * @param {IdTokenSignerConfig | IdTokenSigner} config  a signer config, or a ready signer to use as it is
 * @returns {IdTokenSigner}
 *
 * @typedef {{ alg: string, sign: (input: IdTokenInput) => Promise<string> }} IdTokenSigner
 *
 * @typedef {Object} IdTokenInput
 * @property {string} subject        the authenticated resource owner → `sub`
 * @property {string} clientId       → `aud`
 * @property {string} issuer         the AS issuer identifier → `iss`
 * @property {string} [nonce]        the authorization-request `nonce` (replay guard)
 * @property {number} [authTime]     unix seconds of the authentication event → `auth_time`
 * @property {string} [acr]          authentication context class reference → `acr`
 * @property {string[]} [amr]        authentication methods references → `amr`
 * @property {string} [sid]          session identifier → `sid`
 * @property {string} [accessToken]  present → bind it via `at_hash`
 */
export function createIdTokenSigner(config) {
  if (!isObject(config)) {
    throw invalidArgument('oidc.idToken requires a config object');
  }
  const alg = requireNonEmptyString(config.alg, 'oidc.idToken.alg');
  if (!ASYMMETRIC_ALGS.includes(alg)) {
    throw invalidArgument(
      `oidc.idToken.alg must be an asymmetric JWS algorithm (${ASYMMETRIC_ALGS.join(', ')}); got ${JSON.stringify(alg)}`,
    );
  }
  // A ready signer (`{ alg, sign }`, e.g. an OpenID Provider add-on's
  // `idTokenSigner`) is used as it is, so one key is configured in one place.
  if (!('signingKey' in config) && 'sign' in config) {
    const ready = /** @type {{ sign: unknown }} */ (config).sign;
    if (!isFunction(ready)) {
      throw invalidArgument('oidc.idToken.sign must be a function');
    }
    return { alg, sign: input => /** @type {IdTokenSigner['sign']} */ (ready)(input) };
  }
  const options = /** @type {IdTokenSignerConfig} */ (config);
  if (isNullish(options.signingKey)) {
    throw invalidArgument('oidc.idToken requires a signingKey');
  }
  const { signingKey, kid } = options;
  const expiresInSec = Math.floor(parseDuration(options.expiresIn ?? DEFAULT_EXPIRES_IN) / 1000);

  return {
    alg,
    /**
     * @param {IdTokenInput} input
     * @returns {Promise<string>}
     */
    async sign(input) {
      /** @type {Record<string, unknown>} */
      const claims = {};
      // The nonce binds the id_token to THIS authorization request; omit it
      // when the flow carried none (a non-OIDC-nonce client).
      if (isNonEmptyString(input.nonce)) {
        claims.nonce = input.nonce;
      }
      if (isNumber(input.authTime)) {
        claims.auth_time = input.authTime;
      }
      if (isNonEmptyString(input.acr)) {
        claims.acr = input.acr;
      }
      if (isArray(input.amr) && input.amr.length > 0) {
        claims.amr = input.amr;
      }
      if (isNonEmptyString(input.sid)) {
        claims.sid = input.sid;
      }
      // at_hash binds the paired access token (OIDC Core §3.1.3.6).
      if (isNonEmptyString(input.accessToken)) {
        claims.at_hash = tokenHash(input.accessToken, alg);
      }
      return /** @type {Promise<string>} */ (
        sign(claims, signingKey, {
          alg,
          issuer: input.issuer,
          subject: input.subject,
          audience: input.clientId,
          expiresIn: expiresInSec,
          ...(isNonEmptyString(kid) ? { kid } : {}),
        })
      );
    },
  };
}
