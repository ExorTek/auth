/**
 * `refresh_token` grant (RFC 6749 §6) with rotation + reuse detection
 * (RFC 9700 §4.14). Every use rotates the token within its family; a
 * presentation of an already-rotated token is treated as theft and
 * revokes the whole family. Scope may be narrowed but never widened, and
 * a DPoP-bound token stays bound to the same key.
 */
import { isNonEmptyString, isNumber } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { randomToken } from '../../internal/state.js';
import { resolveTokenAudience } from '../security/resource.js';
import { narrowScope } from '../security/scope.js';
import { buildAccessResponse, isFamilyRevoked, revokeFamilyTokens, withFamilyClaim } from './_issue.js';

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {{ config: import('../config.js').ResolvedServerConfig, client: import('../clients.js').Client, dpopJkt?: string, confirmation?: Record<string, string> }} ctx
 * @returns {Promise<Record<string, unknown>>}
 */
export async function refreshTokenGrant(req, ctx) {
  const { config, client } = ctx;

  if (!client.grantTypes.includes('refresh_token')) {
    throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client may not use the refresh_token grant');
  }

  const presented = req.form.refresh_token;
  if (!isNonEmptyString(presented)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing refresh_token');
  }

  const record = await config.stores.refresh.get(presented);
  // Expiry is checked here too: a custom store may hand back a record it
  // has not expired itself.
  if (!record || (isNumber(record.expiresAt) && record.expiresAt <= Date.now())) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'refresh token is invalid or expired');
  }

  // Before reuse detection: a client that was never issued this token must
  // not be able to burn another client's family by presenting it.
  if (record.clientId !== client.clientId) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'refresh token was issued to a different client');
  }

  // Reuse of a rotated/revoked token — the token has leaked. Burn the
  // family so the attacker and the victim both lose access.
  if (record.used === true || record.revoked === true) {
    await revokeFamilyTokens(config, record.familyId);
    throw new ServerError(
      ProtocolError.INVALID_GRANT,
      'refresh token reuse detected; the token family has been revoked',
    );
  }

  // The family was burned while this token was being minted (a rotation or a
  // code redemption that overlapped the revocation): the record itself was
  // written after the members were walked and carries no flag.
  if (await isFamilyRevoked(config, record.familyId)) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'refresh token is invalid or expired');
  }

  if (isNonEmptyString(record.dpopJkt) && record.dpopJkt !== ctx.dpopJkt) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'DPoP key does not match the one bound to the refresh token');
  }

  const scope = narrowScope(req.form.scope, record.scope, 'the originally granted scope');
  const audience = resolveTokenAudience(req.form.resource, record.resource, config, client);

  // Rotate before issuing anything: mint the successor in the same family
  // and claim the presented token. The store's rotate is a compare-and-set,
  // so of two simultaneous redemptions of the SAME token exactly one wins;
  // the loser is handled exactly like a replay and burns the family.
  //
  // The successor inherits the family's absolute expiry: rotation renews the
  // token, not the grant, so a refresh family still dies `refreshTokenTtl`
  // after the user authorized it. (A record written before expiries were
  // carried gets a fresh one rather than none.)
  const nextToken = randomToken();
  const rotated = await config.stores.refresh.rotate(presented, {
    token: nextToken,
    familyId: record.familyId,
    clientId: client.clientId,
    // RFC 6749 §6: the new refresh token's scope MUST be identical to the
    // presented one's — a narrowed request narrows this access token only.
    scope: record.scope,
    subject: record.subject,
    resource: record.resource,
    dpopJkt: record.dpopJkt,
    authorizationDetails: record.authorizationDetails,
    expiresAt: isNumber(record.expiresAt) ? record.expiresAt : Date.now() + config.refreshTokenTtlMs,
  });
  if (rotated === false) {
    await revokeFamilyTokens(config, record.familyId);
    throw new ServerError(
      ProtocolError.INVALID_GRANT,
      'refresh token reuse detected; the token family has been revoked',
    );
  }

  const body = await buildAccessResponse(config, {
    subject: /** @type {string} */ (record.subject),
    clientId: client.clientId,
    scope,
    audience,
    // The access token follows the key that signed this request; for a
    // key-bound (public client) record the check above made them equal.
    dpopJkt: ctx.dpopJkt ?? record.dpopJkt,
    confirmation: ctx.confirmation,
    // RFC 9396 §7: every access token of the grant carries the granted details.
    extra: withFamilyClaim(
      record.familyId,
      record.authorizationDetails === undefined ? undefined : { authorization_details: record.authorizationDetails },
    ),
  });
  body.refresh_token = nextToken;

  return body;
}
