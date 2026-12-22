/**
 * JAR + JARM (RFC 9101 + OIDC JARM). JAR — the `request` parameter is a
 * signed JWT (a "request object") carrying the authorization parameters,
 * so they are integrity-protected and the client is authenticated at the
 * authorization endpoint. JARM — the authorization RESPONSE is returned as
 * a signed JWT (`response_mode=jwt`), so `code` / `state` / `iss` can't be
 * tampered with in the front channel.
 *
 * Request objects are verified with the client's registered keys (the
 * same JWKS used for `private_key_jwt`); the embedded `client_id` must
 * match the outer one, and the parameters inside the JWT win over any
 * duplicated query parameters (RFC 9101 §5).
 */
import { sign as jwtSign, verify as jwtVerify, decode as jwtDecode, JwtError } from '@exortek/jwt';
import { isNonEmptyString, isNumber, isObject, isString } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { clientJtiKey } from './replay.js';

// A JAR request object is short-lived; bound its accepted lifetime so a
// captured one cannot be replayed indefinitely, and remember its `jti`
// (required at PAR and under FAPI) for that window — through the server's replay guard,
// shareable across nodes via `stores.replay` — so a single-use request
// object cannot be replayed at all.
const MAX_REQUEST_OBJECT_LIFETIME_MS = 300_000; // 5 minutes

// RFC 9101 §10.8: a request object is explicitly typed, so it cannot be
// confused with another JWT signed by the same client key.
const REQUEST_OBJECT_TYP = 'oauth-authz-req+jwt';

/**
 * A `typ` header as a comparable value: media types are case-insensitive and
 * the `application/` prefix is optional (RFC 7515 §4.1.9).
 *
 * @param {unknown} typ
 * @returns {string | undefined}
 */
function normalizeTyp(typ) {
  return isString(typ) ? typ.toLowerCase().replace(/^application\//, '') : undefined;
}

/**
 * @param {unknown} typ
 * @returns {boolean}
 */
export function isRequestObjectTyp(typ) {
  return normalizeTyp(typ) === REQUEST_OBJECT_TYP;
}

const REQUEST_OBJECT_ALGS = new Set([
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

/**
 * Verify a JAR request object and return the authorization parameters it
 * carries, spending its `jti` (a reuse is refused). `outerClientId` is the
 * `client_id` sent as a plain parameter (RFC 9101 requires it alongside
 * `request`).
 *
 * @param {string} requestJwt
 * @param {string | undefined} outerClientId
 * @param {Record<string, any>} config
 * @param {{ pushed?: boolean }} [options]  `pushed`: the object arrived at PAR, which requires `jti`
 * @returns {Promise<Record<string, unknown>>}
 */
export async function verifyRequestObject(requestJwt, outerClientId, config, options) {
  const { params, claimJti } = await parseRequestObject(requestJwt, outerClientId, config, options);
  await claimJti();
  return params;
}

/**
 * Verify a request object WITHOUT spending its `jti`. The caller invokes
 * `claimJti()` once the request reaches a final decision — the authorization
 * endpoint may have to send the user to a login page first and be called
 * again with the same request object, which must not look like a replay.
 *
 * @param {string} requestJwt
 * @param {string | undefined} outerClientId
 * @param {Record<string, any>} config
 * @param {{ pushed?: boolean }} [options]
 * @returns {Promise<{ params: Record<string, unknown>, claimJti: () => Promise<void> }>}
 */
export async function parseRequestObject(requestJwt, outerClientId, config, { pushed = false } = {}) {
  let unverified;
  try {
    unverified = jwtDecode(requestJwt);
  } catch {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object is not a well-formed JWT');
  }

  const clientId = unverified?.payload?.client_id ?? unverified?.payload?.iss;
  if (!isNonEmptyString(clientId) || (isNonEmptyString(outerClientId) && outerClientId !== clientId)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object client_id does not match the request');
  }

  // `allowUntypedRequestObject` tolerates a missing or generic `JWT` typ from
  // older client libraries, never a JWT typed for another purpose.
  const typ = unverified.header?.typ;
  const untyped = typ === undefined || normalizeTyp(typ) === 'jwt';
  if (!isRequestObjectTyp(typ) && !(untyped && config.allowUntypedRequestObject === true)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, `request object typ must be ${REQUEST_OBJECT_TYP}`);
  }

  const alg = unverified.header?.alg;
  if (!isNonEmptyString(alg) || !REQUEST_OBJECT_ALGS.has(alg)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, `request object alg ${JSON.stringify(alg)} is not accepted`);
  }

  // From here to a verified signature every failure answers the same, so an
  // unknown client_id cannot be told apart from a registered one.
  const unverifiable = (detail, cause) =>
    new ServerError(ProtocolError.INVALID_REQUEST, 'request object signature is invalid', { detail, cause });

  let client;
  try {
    client = await config.registry.getClient(clientId);
  } catch (err) {
    // A malformed registry record; a registry that is down stays a fault.
    throw err instanceof ServerError ? unverifiable(err.message, err.cause) : err;
  }
  if (!client) {
    throw unverifiable(`unknown client ${JSON.stringify(clientId)}`);
  }

  let payload;
  try {
    const keys = await config.clientKeys(client);
    payload = (await jwtVerify(requestJwt, keys, { alg: [alg], audience: config.issuer })).payload;
  } catch (err) {
    // A `JwtError` is a bad signature; anything else (no registered keys, a
    // remote JWKS that is down, a failing custom resolver) must not surface
    // as a 500 either.
    const expected = err instanceof JwtError || err instanceof ServerError;
    throw unverifiable(expected ? err.message : 'client keys could not be resolved', err);
  }

  // RFC 9101 §10.8: a `sub` naming the client is what a client assertion
  // carries, so a request object must not have it.
  if (payload.sub === clientId) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object sub must not be the client_id');
  }

  // RFC 9101 §6.1: the request object must carry `exp`. Bound its lifetime
  // and (when it names a `jti`) reject a reuse — otherwise a front-channel
  // request object with a far-future / absent exp replays forever.
  if (!isNumber(payload.exp)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object must set exp');
  }
  if (payload.exp * 1000 - Date.now() > MAX_REQUEST_OBJECT_LIFETIME_MS) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object lifetime exceeds the accepted maximum');
  }
  const jti = payload.jti;
  if ((pushed || config.fapi) && !isNonEmptyString(jti)) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object must set jti');
  }
  // Same namespace and key as client assertions: both are JWTs signed by the
  // client, so one `jti` is good for one of them, once, per client.
  const claimJti = async () => {
    if (
      isNonEmptyString(jti) &&
      (await config.replay.seen('assertion', clientJtiKey(clientId, jti), MAX_REQUEST_OBJECT_LIFETIME_MS))
    ) {
      throw new ServerError(ProtocolError.INVALID_REQUEST, 'request object jti has already been used (replay)');
    }
  };

  // Project the JWT claims onto authorization parameters. `iss` / `aud` /
  // `exp` / `nbf` are JWT envelope claims, not authorization params.
  const params = { ...payload };
  delete params.iss;
  delete params.aud;
  delete params.exp;
  delete params.nbf;
  delete params.iat;
  delete params.jti;
  params.client_id = clientId;
  return { params, claimJti };
}

/**
 * Sign an authorization response as a JARM JWT (`response` parameter).
 * The AS returns this instead of bare `code` / `state` query params when
 * the client requests `response_mode=jwt`.
 *
 * @param {Record<string, unknown>} responseParams   e.g. `{ code, state, iss }`
 * @param {string} audience                           the client_id
 * @param {Record<string, any>} config
 * @returns {Promise<string>}
 */
export async function signJarmResponse(responseParams, audience, config) {
  if (!isObject(config.jarm) || config.jarm.signingKey === undefined) {
    throw new ServerError(ProtocolError.INVALID_REQUEST, 'this server is not configured to issue JARM responses');
  }
  return jwtSign({ ...responseParams }, config.jarm.signingKey, {
    alg: config.jarm.alg,
    issuer: config.issuer,
    audience,
    expiresIn: 120,
  });
}
