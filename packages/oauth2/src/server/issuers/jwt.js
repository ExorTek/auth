/**
 * JWT access-token issuer — the default, blessed backend (PLAN: JWT
 * profile RFC 9068). Signs `typ: "at+jwt"` access tokens through
 * `@exortek/jwt` and verifies them back for introspection. Refresh
 * tokens are NOT JWTs — they are opaque and live in the refresh store;
 * this issuer only mints/validates the access token.
 *
 * An issuer is a strategy with a uniform contract so `createServer` is
 * backend-agnostic:
 *   issue(grant, ctx)  → { accessToken, tokenType, expiresIn, jti }
 *   introspect(token)  → { active, claims } (verifies signature + exp)
 * `@exortek/paseto` provides the same contract via `pasetoIssuer`.
 */
import { sign, verify, JwtError } from '@exortek/jwt';
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isNonEmptyString, isNullish, isObject } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { requireNonEmptyString } from '../../internal/guards.js';

const DEFAULT_EXPIRES_IN = '10m';

// Minimum HMAC secret length in bytes: the hash output size (RFC 7518 §3.2).
const HMAC_MIN_BYTES = Object.freeze({ HS256: 32, HS384: 48, HS512: 64 });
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
 * Fail at construction, not on the first token request: the algorithm must
 * be a real signing algorithm (never `none`) and the key must fit it. The
 * constructor is synchronous, so this is a static check rather than a trial
 * sign + verify.
 *
 * @param {string} alg
 * @param {unknown} key
 * @param {string} name  which option is being checked, for the message
 */
function assertKeyFitsAlg(alg, key, name) {
  const hmacMin = HMAC_MIN_BYTES[alg];
  if (hmacMin === undefined && !ASYMMETRIC_ALGS.includes(alg)) {
    throw new OAuth2Error(
      ErrorCode.INVALID_ARGUMENT,
      `jwtIssuer.alg ${JSON.stringify(alg)} is not a supported JWS algorithm`,
    );
  }
  const isKeyObject = typeof key === 'object' && key !== null && typeof key.type === 'string';
  if (hmacMin !== undefined) {
    if (isKeyObject && key.type !== 'secret') {
      throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `jwtIssuer.${name} must be a secret key for ${alg}`);
    }
    const bytes = isKeyObject
      ? key.symmetricKeySize
      : typeof key === 'string'
        ? Buffer.byteLength(key)
        : key instanceof Uint8Array
          ? key.byteLength
          : undefined;
    if (bytes !== undefined && bytes < hmacMin) {
      throw new OAuth2Error(
        ErrorCode.INVALID_ARGUMENT,
        `jwtIssuer.${name} is ${bytes} bytes; ${alg} needs at least ${hmacMin}`,
      );
    }
  } else if (isKeyObject && key.type === 'secret') {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, `jwtIssuer.${name} must be an asymmetric key for ${alg}`);
  }
}

/**
 * @typedef {Object} JwtIssuerConfig
 * @property {import('node:crypto').KeyObject | string | Uint8Array} signingKey   private (asymmetric) or shared (HMAC) key
 * @property {import('node:crypto').KeyObject | string | Uint8Array} [verificationKey]  public key for introspection; defaults to `signingKey` (HMAC)
 * @property {string} alg                                                         JWS alg, e.g. `'RS256'` / `'ES256'` / `'EdDSA'`
 * @property {string | number} [expiresIn]                                        access-token lifetime (default `'10m'`)
 * @property {string} [kid]                                                        `kid` header, so a resource server can pick the key
 *
 * @typedef {Object} GrantContext
 * @property {string} issuer                    the AS issuer identifier (→ `iss`)
 *
 * @typedef {Object} AccessGrant
 * @property {string} subject                   resource owner (or client id for client_credentials) → `sub`
 * @property {string} clientId                  → `client_id`
 * @property {string[]} [scope]                 → space-delimited `scope`
 * @property {string | string[]} [audience]     resource indicator(s) (RFC 8707) → `aud`; falls back to `clientId`
 * @property {string} [dpopJkt]                 DPoP key thumbprint → `cnf.jkt` (RFC 9449)
 * @property {Record<string, unknown>} [extra]  additional claims (e.g. `authorization_details`)
 */

/**
 * @param {JwtIssuerConfig} config
 */
export function jwtIssuer(config) {
  if (!isObject(config)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'jwtIssuer requires a config object');
  }
  requireNonEmptyString(config.alg, 'jwtIssuer.alg');
  if (isNullish(config.signingKey)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'jwtIssuer requires a signingKey');
  }
  const { signingKey, alg, kid } = config;
  const verificationKey = config.verificationKey ?? signingKey;
  assertKeyFitsAlg(alg, signingKey, 'signingKey');
  assertKeyFitsAlg(alg, verificationKey, 'verificationKey');
  const expiresInMs = parseDuration(config.expiresIn ?? DEFAULT_EXPIRES_IN);
  const expiresInSec = Math.floor(expiresInMs / 1000);

  return {
    /**
     * Mint an RFC 9068 JWT access token.
     *
     * @param {AccessGrant} grant
     * @param {GrantContext} ctx
     * @returns {Promise<{ accessToken: string, tokenType: string, expiresIn: number, jti: string }>}
     */
    async issue(grant, ctx) {
      // RFC 9068 §3 mandates iss, exp, aud, sub, client_id, iat, jti.
      /** @type {Record<string, unknown>} */
      const claims = {
        client_id: grant.clientId,
        ...(isObject(grant.extra) ? grant.extra : {}),
      };
      if (isArray(grant.scope) && grant.scope.length > 0) {
        claims.scope = grant.scope.join(' ');
      }
      const confirmation = resolveConfirmation(grant);
      if (confirmation) {
        // Sender-constrain the token: `cnf.jkt` for DPoP (RFC 9449 §6) or
        // `cnf.x5t#S256` for a certificate-bound token (RFC 8705 §3).
        claims.cnf = confirmation;
      }

      const audience = resolveAudience(grant);
      const token = await sign(claims, signingKey, {
        alg,
        typ: 'at+jwt',
        issuer: ctx.issuer,
        subject: grant.subject,
        audience,
        expiresIn: expiresInSec,
        jwtId: true,
        ...(isNonEmptyString(kid) ? { kid } : {}),
        returnMetadata: true,
      });

      return {
        accessToken: token.token,
        // DPoP-bound tokens use the DPoP token type; certificate-bound
        // (mTLS) tokens remain Bearer (RFC 8705 §3.1).
        tokenType: isNonEmptyString(grant.dpopJkt) ? 'DPoP' : 'Bearer',
        expiresIn: expiresInSec,
        jti: token.jti,
      };
    },

    /**
     * Verify a JWT access token for introspection (RFC 7662). A bad
     * signature / expired token is simply `{ active: false }` — never a
     * thrown error, since introspection reports inactivity, not failure.
     *
     * @param {string} token
     * @param {{ issuer: string }} ctx
     * @returns {Promise<{ active: boolean, claims?: Record<string, unknown> }>}
     */
    async introspect(token, ctx) {
      if (!isNonEmptyString(token)) {
        return { active: false };
      }
      try {
        const { header, payload } = await verify(token, verificationKey, {
          alg: [alg],
          issuer: ctx.issuer,
        });
        // RFC 9068 §4: only an `at+jwt` typed token is an access token.
        // Refusing any other `typ` stops an id_token / JARM response /
        // client assertion signed with the same key from introspecting as
        // an active access token (token-exchange reuses this path).
        if (header.typ !== 'at+jwt') {
          return { active: false };
        }
        return { active: true, claims: payload };
      } catch (err) {
        if (err instanceof JwtError) {
          return { active: false };
        }
        throw err;
      }
    },
  };
}

/**
 * Build the `cnf` confirmation claim from a DPoP thumbprint or an
 * explicit confirmation object (e.g. mTLS `x5t#S256`).
 *
 * @param {AccessGrant & { confirmation?: Record<string, unknown> }} grant
 * @returns {Record<string, unknown> | undefined}
 */
function resolveConfirmation(grant) {
  if (isNonEmptyString(grant.dpopJkt)) {
    return { jkt: grant.dpopJkt };
  }
  if (isObject(grant.confirmation)) {
    return grant.confirmation;
  }
  return undefined;
}

/**
 * @param {AccessGrant} grant
 * @returns {string | string[]}
 */
function resolveAudience(grant) {
  if (isArray(grant.audience) && grant.audience.length > 0) {
    return grant.audience;
  }
  if (isNonEmptyString(grant.audience)) {
    return grant.audience;
  }
  // No resource indicator: the token is scoped to the requesting client.
  // RFC 9068 still requires an `aud`, so use the client id.
  return grant.clientId;
}
