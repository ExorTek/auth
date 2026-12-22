/**
 * Client authentication at the token / introspection / revocation / PAR
 * endpoints. Resolves and verifies the requesting client by the method
 * its registration declares — a client can never be downgraded to a
 * weaker method than it registered:
 *   - `none`                        public client (PKCE carries security).
 *   - `client_secret_basic`/`post`  HTTP Basic / body secret, constant-time.
 *   - `client_secret_jwt`           HS256 assertion keyed by the secret (RFC 7523).
 *   - `private_key_jwt`             asymmetric assertion, key from the client JWKS (RFC 7523).
 *   - `tls_client_auth` /
 *     `self_signed_tls_client_auth` mutual-TLS client certificate (RFC 8705).
 *
 * The assertion `aud` MUST be the AS issuer identifier, never a guessed
 * endpoint — this is the audience-injection mitigation (threat #19,
 * 2026 security-topics update), which also lets one assertion serve every
 * endpoint of the same AS.
 *
 * Until the caller has proved who it is, every `invalid_client` failure that
 * involves a registration answers exactly like an unknown id, so a caller
 * cannot learn which ids are registered or how. The precise reason is kept on
 * `err.detail`.
 */
import { createHash } from 'node:crypto';

import { verify as jwtVerify, decode as jwtDecode, JwtError } from '@exortek/jwt';
import { timingSafeEqual } from '@exortek/shared/timing-safe';
import { encode as base64urlEncode } from '@exortek/shared/base64url';
import { isNonEmptyString, isNumber, isObject } from '@exortek/shared/predicates';

import { ProtocolError, ServerError } from '../errors.js';
import { readClientCredentials } from '../request.js';
import { parseDn, sameDn, subjectAttributes } from './dn.js';
import { isRequestObjectTyp } from './jar-jarm.js';

const JWT_BEARER_ASSERTION = 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer';
// RFC 7523 §3 requires `exp`; bound its reach so the jti replay guard
// actually covers the token's whole life.
const MAX_ASSERTION_LIFETIME_MS = 300_000; // 5 minutes
// Claims of an authorization request that a client assertion (RFC 7523 §3) has
// no use for. `client_id`, `scope` and `state` are left out: an assertion may
// carry extra claims, and every request object this server accepts has
// `response_type` and `redirect_uri`.
const AUTHORIZATION_REQUEST_CLAIMS = ['response_type', 'redirect_uri', 'code_challenge'];
// The one answer for every failure that involves a registration.
const INVALID_CREDENTIALS = 'invalid client credentials';
const ASSERTION_ALGS = new Set([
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
 * Resolve and authenticate the client behind a request.
 *
 * @param {import('../request.js').ServerRequest} req
 * @param {Record<string, any>} config
 * @returns {Promise<import('../clients.js').Client>}
 */
export async function authenticateClient(req, config) {
  // Assertion auth carries the client_id inside the signed JWT.
  const assertionType = req.form.client_assertion_type;
  if (isNonEmptyString(assertionType)) {
    return authenticateAssertion(req, config, assertionType);
  }

  const creds = readClientCredentials(req);
  const clientId = creds?.clientId ?? req.form.client_id;
  if (!isNonEmptyString(clientId)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client authentication required');
  }
  return asClientFailure(async () => verifyClient(req, creds, await findClient(config, clientId)));
}

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {ReturnType<typeof readClientCredentials>} creds
 * @param {import('../clients.js').Client} client
 * @returns {Promise<import('../clients.js').Client>}
 */
async function verifyClient(req, creds, client) {
  // The registered method drives verification — a client can never be
  // authenticated by a weaker method than it registered.
  const method = client.tokenEndpointAuthMethod;
  if (method === 'none') {
    if (creds && isNonEmptyString(creds.clientSecret)) {
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'public client must not present a client_secret');
    }
    return client;
  }
  if (method === 'client_secret_basic' || method === 'client_secret_post') {
    if (!creds || creds.via !== method) {
      throw new ServerError(ProtocolError.INVALID_CLIENT, `client must authenticate with ${method}`);
    }
    verifySecret(creds.clientSecret, client.clientSecret);
    return client;
  }
  if (method === 'tls_client_auth' || method === 'self_signed_tls_client_auth') {
    return authenticateByCertificate(req, client);
  }
  // private_key_jwt / client_secret_jwt registered but presented no assertion.
  throw new ServerError(ProtocolError.INVALID_CLIENT, `client ${JSON.stringify(client.clientId)} must use ${method}`);
}

/**
 * Compute the mTLS certificate-bound confirmation (`cnf.x5t#S256`) for a
 * client that authenticated with a certificate, so the issued token is
 * bound to that certificate (RFC 8705 §3). Returns `undefined` for
 * non-mTLS clients.
 *
 * @param {import('../request.js').ServerRequest} req
 * @param {import('../clients.js').Client} client
 * @returns {Record<string, string> | undefined}
 */
export function certificateConfirmation(req, client) {
  const method = client.tokenEndpointAuthMethod;
  if ((method === 'tls_client_auth' || method === 'self_signed_tls_client_auth') && isObject(req.clientCertificate)) {
    return { 'x5t#S256': certThumbprint(req.clientCertificate) };
  }
  return undefined;
}

// UNIFORM FAILURE

/**
 * Run the part of authentication that depends on the registration, replacing
 * any `invalid_client` with the one public answer. Other errors (a store that
 * is down) pass through.
 *
 * @template T
 * @param {() => Promise<T>} authenticate
 * @returns {Promise<T>}
 */
async function asClientFailure(authenticate) {
  try {
    return await authenticate();
  } catch (err) {
    if (err instanceof ServerError && err.code === ProtocolError.INVALID_CLIENT) {
      throw new ServerError(err.code, INVALID_CREDENTIALS, { detail: err.detail ?? err.message, cause: err.cause });
    }
    throw err;
  }
}

/**
 * @param {Record<string, any>} config
 * @param {string} clientId
 * @returns {Promise<import('../clients.js').Client>}
 */
async function findClient(config, clientId) {
  const client = await config.registry.getClient(clientId);
  if (!client) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, `unknown client ${JSON.stringify(clientId)}`);
  }
  return client;
}

// SECRET

/**
 * @param {string | undefined} presented
 * @param {string | undefined} registered
 */
function verifySecret(presented, registered) {
  if (!isNonEmptyString(presented) || !isNonEmptyString(registered)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, INVALID_CREDENTIALS);
  }
  const a = Buffer.from(presented, 'utf8');
  const b = Buffer.from(registered, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, INVALID_CREDENTIALS);
  }
}

// ASSERTION (private_key_jwt / client_secret_jwt, RFC 7523)

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {Record<string, any>} config
 * @param {string} assertionType
 * @returns {Promise<import('../clients.js').Client>}
 */
async function authenticateAssertion(req, config, assertionType) {
  if (assertionType !== JWT_BEARER_ASSERTION) {
    throw new ServerError(
      ProtocolError.INVALID_CLIENT,
      `unsupported client_assertion_type ${JSON.stringify(assertionType)}`,
    );
  }
  const assertion = req.form.client_assertion;
  if (!isNonEmptyString(assertion)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'missing client_assertion');
  }

  // Read the unverified claims only to discover which client (and thus
  // which key + method) to verify against.
  let unverified;
  try {
    unverified = jwtDecode(assertion);
  } catch {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion is not a well-formed JWT');
  }
  // A request object travels through the browser, so it must never work as a
  // credential. Judged on the JWT alone, before any registration is read.
  if (
    isRequestObjectTyp(unverified.header?.typ) ||
    AUTHORIZATION_REQUEST_CLAIMS.some(claim => unverified.payload?.[claim] !== undefined)
  ) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion must not be a request object');
  }
  const clientId = unverified?.payload?.sub;
  if (!isNonEmptyString(clientId) || unverified.payload.iss !== clientId) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion iss and sub must both equal the client_id');
  }

  const { client, payload } = await asClientFailure(async () =>
    verifyAssertion(config, assertion, unverified.header?.alg, await findClient(config, clientId)),
  );

  // Past this point the caller has proved it holds the client's key, so a
  // specific reason reveals nothing about which ids are registered.

  // RFC 7523 §3: `exp` is REQUIRED, and a short life keeps the jti replay
  // cache meaningful. `jwtVerify` enforces exp only when present, so check
  // presence + bound here.
  if (!isNumber(payload.exp)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion must set exp');
  }
  if (payload.exp * 1000 - Date.now() > MAX_ASSERTION_LIFETIME_MS) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion lifetime exceeds the accepted maximum');
  }

  await assertSingleUse(client.clientId, payload.jti, config.replay);
  return client;
}

/**
 * @param {Record<string, any>} config
 * @param {string} assertion
 * @param {string | undefined} alg   from the unverified header
 * @param {import('../clients.js').Client} client
 * @returns {Promise<{ client: import('../clients.js').Client, payload: Record<string, any> }>}
 */
async function verifyAssertion(config, assertion, alg, client) {
  // Resolve the verification key + alg per the registered method. These
  // pre-checks throw outside the try below, so the only exception the
  // catch handles is a genuine verification failure from `jwtVerify`.
  const method = client.tokenEndpointAuthMethod;
  /** @type {import('node:crypto').KeyObject | Buffer | Function} */
  let keyish;
  if (method === 'client_secret_jwt') {
    if (alg !== 'HS256') {
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_secret_jwt requires HS256');
    }
    keyish = Buffer.from(client.clientSecret, 'utf8');
  } else if (method === 'private_key_jwt') {
    if (!isNonEmptyString(alg) || !ASSERTION_ALGS.has(alg)) {
      throw new ServerError(
        ProtocolError.INVALID_CLIENT,
        `private_key_jwt alg ${JSON.stringify(alg)} is not an accepted asymmetric algorithm`,
      );
    }
    keyish = await resolveClientKeys(config, client);
  } else {
    throw new ServerError(
      ProtocolError.INVALID_CLIENT,
      `client ${JSON.stringify(client.clientId)} is not registered for assertion authentication`,
    );
  }

  let payload;
  try {
    // aud MUST be the issuer identifier (threat #19) — jwtVerify enforces it.
    ({ payload } = await jwtVerify(assertion, keyish, { alg: [alg], audience: config.issuer }));
  } catch (err) {
    if (err instanceof ServerError) {
      throw err;
    }
    // Includes a remote JWKS that is down or unreachable (a `JwksError`):
    // an unauthenticated caller must not be able to turn that into a 500.
    throw new ServerError(
      ProtocolError.INVALID_CLIENT,
      err instanceof JwtError ? 'client_assertion verification failed' : 'client keys could not be resolved',
      { cause: err },
    );
  }
  return { client, payload };
}

/**
 * A `jti` is single-use within the accepted assertion lifetime.
 *
 * @param {string} clientId  scopes the key so another client's jti cannot collide
 * @param {unknown} jti
 * @param {import('./replay.js').ReplayGuard} replay
 */
async function assertSingleUse(clientId, jti, replay) {
  if (!isNonEmptyString(jti)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion is missing jti');
  }
  if (await replay.seen('assertion', `${clientId}:${jti}`, MAX_ASSERTION_LIFETIME_MS)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client_assertion jti has already been used (replay)');
  }
}

// mTLS (RFC 8705)

/**
 * @param {import('../request.js').ServerRequest} req
 * @param {import('../clients.js').Client} client
 * @returns {Promise<import('../clients.js').Client>}
 */
async function authenticateByCertificate(req, client) {
  const cert = req.clientCertificate;
  if (!isObject(cert)) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'mTLS client authentication requires a client certificate');
  }

  if (client.tokenEndpointAuthMethod === 'tls_client_auth') {
    // PKI mTLS (RFC 8705 §2.1): the chain must have been verified by the TLS
    // layer — otherwise any self-signed certificate carrying the right
    // subject would pass — and the subject DN must match the registered one.
    if (req.clientCertificateAuthorized !== true) {
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'client certificate chain was not verified');
    }
    const presented = subjectAttributes(/** @type {any} */ (cert).subject);
    const registered = isNonEmptyString(client.tlsClientAuthSubjectDn)
      ? parseDn(client.tlsClientAuthSubjectDn)
      : undefined;
    if (!presented || !registered || !sameDn(presented, registered)) {
      throw new ServerError(
        ProtocolError.INVALID_CLIENT,
        'client certificate subject does not match the registered value',
      );
    }
    return client;
  }
  if (client.tokenEndpointAuthMethod === 'self_signed_tls_client_auth') {
    // Self-signed mTLS: the certificate itself is the credential, so its
    // thumbprint must equal the registered one (RFC 8705 §2.2).
    const thumb = certThumbprint(cert);
    if (!thumbprintMatches(client, thumb)) {
      throw new ServerError(ProtocolError.INVALID_CLIENT, 'client certificate is not registered for this client');
    }
    return client;
  }
  throw new ServerError(
    ProtocolError.INVALID_CLIENT,
    `client ${JSON.stringify(client.clientId)} is not registered for mTLS`,
  );
}

/**
 * @param {object} cert   a Node TLS PeerCertificate (or a compatible shape)
 * @returns {string} base64url SHA-256 of the DER certificate (`x5t#S256`)
 */
function certThumbprint(cert) {
  const der = /** @type {any} */ (cert).raw;
  if (der === undefined) {
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client certificate has no DER encoding to fingerprint');
  }
  return base64urlEncode(createHash('sha256').update(der).digest());
}

/**
 * Compare the presented certificate's thumbprint with the one registered
 * for a `self_signed_tls_client_auth` client (RFC 8705 §2.2).
 *
 * @param {import('../clients.js').Client} client
 * @param {string} thumb
 * @returns {boolean}
 */
function thumbprintMatches(client, thumb) {
  if (!isNonEmptyString(client.certificateThumbprint)) {
    return false;
  }
  const a = Buffer.from(client.certificateThumbprint, 'utf8');
  const b = Buffer.from(thumb, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Resolve the client's verification keys; any failure that is not already a
 * protocol error (a `JwksError`, a network error from a custom resolver) is
 * the client's key set being unavailable, so it answers `invalid_client`.
 *
 * @param {Record<string, any>} config
 * @param {import('../clients.js').Client} client
 */
async function resolveClientKeys(config, client) {
  try {
    return await config.clientKeys(client);
  } catch (err) {
    if (err instanceof ServerError) {
      throw err;
    }
    throw new ServerError(ProtocolError.INVALID_CLIENT, 'client keys could not be resolved', { cause: err });
  }
}
