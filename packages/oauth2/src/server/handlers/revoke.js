/**
 * Token revocation endpoint (RFC 7009). An authenticated client submits a
 * `token` and the server invalidates it. Revoking a refresh token burns
 * its whole rotation family (RFC 7009 §2.1 — related tokens SHOULD be
 * revoked); an access token is deny-listed by `jti` until it expires.
 *
 * Per RFC 7009 §2.2 the endpoint returns `200` for a token that is
 * unknown, already revoked, or not owned by the caller — revocation is
 * idempotent and must not leak whether a token existed. Only a bad
 * request or failed client authentication is an error.
 */
import { isNonEmptyString, isNumber } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { normalizeRequest } from '../request.js';
import { json, jsonError } from '../response.js';
import { authenticateClient } from '../security/client-auth.js';
import { revokeFamilyTokens } from '../grants/_issue.js';

/**
 * @param {Record<string, any>} config
 * @returns {(raw: import('../request.js').RawRequest) => Promise<import('../response.js').ServerResponse>}
 */
export function createRevokeHandler(config) {
  return async function revokeHandler(raw) {
    try {
      const req = normalizeRequest(raw);
      if (req.method !== 'POST') {
        throw new ServerError(ProtocolError.INVALID_REQUEST, 'the revocation endpoint only accepts POST');
      }

      const client = await authenticateClient(req, config);

      const token = req.form.token;
      if (!isNonEmptyString(token)) {
        throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing token');
      }

      // RFC 7009 §2.1: `token_type_hint` is optional, but a value the
      // server does not support is `unsupported_token_type`.
      const hint = req.form.token_type_hint;
      if (isNonEmptyString(hint) && hint !== 'access_token' && hint !== 'refresh_token') {
        throw new ServerError(
          ProtocolError.UNSUPPORTED_TOKEN_TYPE,
          `unsupported token_type_hint ${JSON.stringify(hint)}`,
        );
      }

      // A client may only revoke its own tokens; a mismatch is silently a
      // no-op (still 200), matching the "don't leak existence" rule.
      //
      // A refresh token burns its whole family (refresh tokens and, via the
      // `fid` claim, the access tokens minted for it). Otherwise the token
      // may be an access token: it is verified like at /introspect and its
      // `jti` is deny-listed until it expires, so /introspect stops
      // reporting it active. Resource servers that validate JWTs locally
      // only see this through introspection or the token's short lifetime.
      // The hint is advisory (RFC 7009 §2.1): both kinds are always searched.
      const record = await config.stores.refresh.get(token);
      if (record) {
        if (record.clientId === client.clientId) {
          await revokeFamilyTokens(config, record.familyId);
        }
      } else {
        const { active, claims } = await config.tokens.introspect(token, { issuer: config.issuer });
        if (active && claims && claims.client_id === client.clientId && isNonEmptyString(claims.jti)) {
          const remainingMs = isNumber(claims.exp) ? claims.exp * 1000 - Date.now() : config.refreshTokenTtlMs;
          if (remainingMs > 0) {
            await config.stores.revocation.revoke(`jti:${claims.jti}`, remainingMs);
          }
        }
      }

      return json(200, {});
    } catch (err) {
      if (err instanceof ServerError) {
        return jsonError(err);
      }
      throw err;
    }
  };
}
