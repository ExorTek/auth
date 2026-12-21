/**
 * PASETO access-token issuer — the alternative to {@link jwtIssuer}
 * (PLAN: "token issuance via @exortek/jwt or @exortek/paseto — caller's
 * choice"). Same strategy contract (`issue` / `introspect`) so
 * `createServer` neither knows nor cares which backend mints the token.
 *
 * Uses PASETO v4.public (Ed25519) — a signed, publicly-verifiable token a
 * resource server checks with the public key, mirroring the JWT profile.
 * PASETO has no `typ`/`cnf` header the way a JWS does; RFC-9068-style
 * claims (`client_id`, `scope`, `cnf`) live in the payload, DPoP binding
 * included.
 */
import { sign, verify, PasetoError, PasetoKey } from '@exortek/paseto';
import { parseDuration } from '@exortek/shared/duration';
import { isArray, isNonEmptyString, isNullish, isObject } from '@exortek/shared/predicates';

import { ErrorCode, OAuth2Error } from '../../internal/errors.js';
import { randomState } from '../../internal/state.js';

const DEFAULT_EXPIRES_IN = '10m';

/**
 * @typedef {Object} PasetoIssuerConfig
 * @property {import('@exortek/paseto').PasetoKey} secretKey   v4 `secret` key (signing) — `generateKeyPair()` or `keys.secret(…)`
 * @property {import('@exortek/paseto').PasetoKey} publicKey   v4 `public` key (introspection) — `generateKeyPair()` or `keys.public(…)`
 * @property {string | number} [expiresIn]                             access-token lifetime (default `'10m'`)
 */

/**
 * @param {PasetoIssuerConfig} config
 */
export function pasetoIssuer(config) {
  if (!isObject(config)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'pasetoIssuer requires a config object');
  }
  if (isNullish(config.secretKey) || isNullish(config.publicKey)) {
    throw new OAuth2Error(ErrorCode.INVALID_ARGUMENT, 'pasetoIssuer requires secretKey and publicKey');
  }
  // Typed keys (algorithm lucidity): refuse raw buffers and swapped
  // purposes at configuration time rather than on the first token.
  if (!isPasetoKey(config.secretKey, 'secret') || !isPasetoKey(config.publicKey, 'public')) {
    throw new OAuth2Error(
      ErrorCode.INVALID_ARGUMENT,
      'pasetoIssuer requires a v4 secret and a v4 public PasetoKey (generateKeyPair() or keys.secret / keys.public)',
    );
  }
  const { secretKey, publicKey } = config;
  const expiresInSec = Math.floor(parseDuration(config.expiresIn ?? DEFAULT_EXPIRES_IN) / 1000);

  return {
    /**
     * @param {import('./jwt.js').AccessGrant} grant
     * @param {import('./jwt.js').GrantContext} ctx
     * @returns {Promise<{ accessToken: string, tokenType: string, expiresIn: number, jti: string }>}
     */
    async issue(grant, ctx) {
      const jti = randomState();
      /** @type {Record<string, unknown>} */
      const claims = {
        client_id: grant.clientId,
        ...(isObject(grant.extra) ? grant.extra : {}),
      };
      if (isArray(grant.scope) && grant.scope.length > 0) {
        claims.scope = grant.scope.join(' ');
      }
      if (isNonEmptyString(grant.dpopJkt)) {
        claims.cnf = { jkt: grant.dpopJkt };
      } else if (isObject(grant.confirmation)) {
        claims.cnf = grant.confirmation;
      }

      const token = sign(claims, secretKey, {
        issuer: ctx.issuer,
        subject: grant.subject,
        audience: audienceString(grant),
        jti,
        expiresIn: `${expiresInSec}s`,
        // PASETO has no JWS `typ` header; the authenticated footer marks
        // this as an access token so introspection can refuse anything
        // else signed with the same key (mirrors the JWT `at+jwt` check).
        footer: 'at+jwt',
      });

      return {
        accessToken: token,
        tokenType: isNonEmptyString(grant.dpopJkt) ? 'DPoP' : 'Bearer',
        expiresIn: expiresInSec,
        jti,
      };
    },

    /**
     * @param {string} token
     * @param {{ issuer: string }} ctx
     * @returns {Promise<{ active: boolean, claims?: Record<string, unknown> }>}
     */
    async introspect(token, ctx) {
      if (!isNonEmptyString(token)) {
        return { active: false };
      }
      try {
        const { payload, footer } = verify(token, publicKey, { issuer: ctx.issuer, complete: true });
        if (footer !== 'at+jwt') {
          return { active: false };
        }
        return { active: true, claims: /** @type {Record<string, unknown>} */ (payload) };
      } catch (err) {
        if (err instanceof PasetoError) {
          return { active: false };
        }
        throw err;
      }
    },
  };
}

/**
 * PASETO `aud` is a single registered claim string; join a multi-resource
 * grant with a space (mirrors how `scope` is encoded).
 *
 * @param {import('./jwt.js').AccessGrant} grant
 * @returns {string}
 */
function audienceString(grant) {
  if (isArray(grant.audience) && grant.audience.length > 0) {
    return grant.audience.join(' ');
  }
  if (isNonEmptyString(grant.audience)) {
    return grant.audience;
  }
  return grant.clientId;
}

/**
 * @param {unknown} key
 * @param {'secret' | 'public'} purpose
 * @returns {boolean}
 */
function isPasetoKey(key, purpose) {
  return key instanceof PasetoKey && key.purpose === purpose;
}
