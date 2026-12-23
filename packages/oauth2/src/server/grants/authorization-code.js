/**
 * `authorization_code` grant (RFC 6749 §4.1.3). Redeems a single-use code
 * for tokens after re-checking every binding made at the authorize step:
 * the code belongs to this client, the `redirect_uri` is identical, and
 * the PKCE `code_verifier` matches the bound challenge. A DPoP-bound code
 * additionally requires the same key at the token endpoint (RFC 9449).
 */
import { isNonEmptyString } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { verifyCodeVerifier } from '../security/pkce.js';
import { resolveTokenAudience } from '../security/resource.js';
import {
  buildAccessResponse,
  refreshAllowed,
  mintRefreshToken,
  maybeIssueIdToken,
  revokeFamilyTokens,
  withFamilyClaim,
} from './_issue.js';

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {{ config: import('../config.js').ResolvedServerConfig, client: import('../clients.js').Client, dpopJkt?: string, confirmation?: Record<string, string> }} ctx
 * @returns {Promise<Record<string, unknown>>}
 */
export async function authorizationCodeGrant(req, ctx) {
  const { config, client } = ctx;

  if (!client.grantTypes.includes('authorization_code')) {
    throw new ServerError(ProtocolError.UNAUTHORIZED_CLIENT, 'client may not use the authorization_code grant');
  }

  const code = req.form.code;
  if (!isNonEmptyString(code)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'missing code');
  }

  // Single-use. With `redeem` the claim is atomic and the record stays behind
  // a `redeemed` marker until its TTL, so a replay always finds it — even
  // one that arrives while the first redemption is still issuing, or after
  // it failed on a bad verifier. A replay revokes the token family the code
  // produced: refresh tokens and, through the `fid` claim, the access tokens
  // (RFC 6749 §4.1.2). Stores without `redeem` fall back to `consume` plus a
  // marker written once the tokens are out.
  //
  // When the store can `peek`, the presenting client and redirect_uri are
  // checked first: any other authenticated client that learns a code could
  // otherwise burn it. A wrong code_verifier from the right client still
  // burns it (it signals a guessing attack).
  if (typeof config.stores.authCode.peek === 'function') {
    const peeked = await config.stores.authCode.peek(code);
    if (peeked && peeked.redeemed !== true) {
      if (peeked.clientId !== client.clientId) {
        throw new ServerError(ProtocolError.INVALID_GRANT, 'authorization code was issued to a different client');
      }
      if (req.form.redirect_uri !== peeked.redirectUri) {
        throw new ServerError(ProtocolError.INVALID_GRANT, 'redirect_uri does not match the authorization request');
      }
    }
  }
  const atomic = typeof config.stores.authCode.redeem === 'function';
  let record;
  let replayed = false;
  if (atomic) {
    const claimed = await /** @type {Required<typeof config.stores.authCode>} */ (config.stores.authCode).redeem(code);
    record = claimed?.record;
    replayed = claimed?.replayed === true;
  } else {
    record = await config.stores.authCode.consume(code);
    replayed = record?.redeemed === true;
  }
  if (replayed) {
    if (isNonEmptyString(record?.familyId)) {
      await revokeFamilyTokens(config, record.familyId);
    }
    throw new ServerError(ProtocolError.INVALID_GRANT, 'authorization code has already been used');
  }
  if (!record) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'authorization code is invalid, expired, or already used');
  }
  if (record.clientId !== client.clientId) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'authorization code was issued to a different client');
  }

  // RFC 6749 §4.1.3: redirect_uri must be present and identical when it
  // was included in the authorization request (it always is here).
  if (req.form.redirect_uri !== record.redirectUri) {
    throw new ServerError(ProtocolError.INVALID_GRANT, 'redirect_uri does not match the authorization request');
  }

  verifyCodeVerifier(req.form.code_verifier, record.codeChallenge);

  // RFC 9449 §10: the token is bound to the key proven on THIS token
  // request (`ctx.dpopJkt`). If the code was pre-bound at authorize time
  // (the optional `dpop_jkt` param → `record.dpopJkt`), that binding must
  // match the presented key.
  if (isNonEmptyString(record.dpopJkt) && record.dpopJkt !== ctx.dpopJkt) {
    throw new ServerError(
      ProtocolError.INVALID_GRANT,
      'DPoP key does not match the one bound to the authorization code',
    );
  }
  const dpopJkt = ctx.dpopJkt ?? record.dpopJkt;

  const audience = resolveTokenAudience(req.form.resource, record.resource, config, client);

  const body = await buildAccessResponse(config, {
    subject: /** @type {string} */ (record.subject),
    clientId: client.clientId,
    scope: record.scope,
    audience,
    dpopJkt,
    confirmation: ctx.confirmation,
    extra: withFamilyClaim(record.familyId, buildExtraClaims(record)),
  });

  // OIDC: an `openid`-scoped request on an OpenID Provider gets an id_token
  // bound to the access token (`at_hash`), the request `nonce`, and the
  // authentication time captured at the authorize step.
  await maybeIssueIdToken(config, body, {
    subject: /** @type {string} */ (record.subject),
    clientId: client.clientId,
    scope: record.scope,
    nonce: record.nonce,
    authTime: record.authTime,
    acr: record.acr,
    amr: record.amr,
    sid: record.sid,
  });

  if (refreshAllowed(config, client)) {
    body.refresh_token = await mintRefreshToken(config, {
      familyId: /** @type {string} */ (record.familyId),
      subject: /** @type {string} */ (record.subject),
      clientId: client.clientId,
      scope: record.scope,
      resource: record.resource,
      // RFC 9396 §7: the granted details hold for the life of the grant.
      authorizationDetails: record.authorizationDetails,
      // RFC 9449 §8: only a public client's refresh token is key-bound.
      dpopJkt: client.isPublic ? dpopJkt : undefined,
    });
  }
  if (!atomic) {
    await config.stores.authCode.save(
      code,
      /** @type {import('../stores.js').AuthCodeRecord} */ ({ redeemed: true, familyId: record.familyId }),
      config.authorizationCodeTtlMs,
    );
  }

  return body;
}

/**
 * @param {Record<string, any>} record
 * @returns {Record<string, unknown> | undefined}
 */
function buildExtraClaims(record) {
  if (record.authorizationDetails === undefined) {
    return undefined;
  }
  // RFC 9396 §7: granted authorization_details are reflected into the
  // access token so the resource server can enforce them.
  return { authorization_details: record.authorizationDetails };
}
