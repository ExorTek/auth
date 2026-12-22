/**
 * `authentication.finish` — verify an assertion returned from
 * `navigator.credentials.get()`. Steps (WebAuthn L3 §7.2):
 *
 *   1. base64url-decode response fields
 *   2. consume challenge token
 *   3. parse clientDataJSON (type == "webauthn.get", check origin)
 *   4. parse authenticatorData (rpIdHash + flags + counter,
 *      typically no attestedCredentialData)
 *   5. verify RP ID hash
 *   6. enforce flag policy
 *   7. verify signature over authData || sha256(clientDataJSON)
 *      with the stored credential's public key
 *   8. counter monotonicity check (roll-back detection)
 */

import { createPublicKey } from 'node:crypto';
import * as base64url from '../internal/base64url.js';
import { parseAuthData } from '../webauthn/auth-data.js';
import { importCoseKey, algorithmForId, assertKeyMatchesAlgorithm, verifyCoseSignature } from '../cose/key.js';
import { decode as decodeCbor } from '../cbor/decode.js';
import { consumePasskeyChallenge } from '../internal/challenge.js';
import { concat } from '../internal/bytes.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import {
  assertCeremonyConfig,
  assertCredentialEnvelope,
  ceremonyResult,
  decodeB64uField,
  sha256,
  verifyClientData,
  verifyRpAndFlags,
} from '../internal/ceremony.js';
import { invalidArgument } from '../internal/guards.js';
import { isString, isObject, isInteger } from '@exortek/shared/predicates';

const CALLER = 'authentication.finish';

/**
 * The stored record the RP hands back, in any of the key forms it may have kept.
 *
 * @typedef {object} StoredCredential
 * @property {string} id
 * @property {string} [userId]
 * @property {string | Uint8Array} [userHandle]
 * @property {string} [publicKeyBase64Url]
 * @property {Uint8Array} [publicKeyBytes]
 * @property {import('node:crypto').JsonWebKey} [publicKeyJwk]
 * @property {import('node:crypto').KeyObject} [publicKey]
 * @property {Map<unknown, unknown>} [publicKeyCose]
 * @property {number} [algorithm]
 * @property {number} counter
 */

/**
 * The fields of the `PublicKeyCredential` JSON this flow reads.
 *
 * @typedef {object} AssertionResponse
 * @property {string} [id]
 * @property {string} [rawId]
 * @property {Record<string, unknown>} response
 * @property {unknown} [clientExtensionResults]
 */

/** @param {any} credential  the stored record */
function importCredentialKey(credential) {
  // The RP hands back whatever it stored at registration. Forms, in order:
  // a ready KeyObject, the COSE Map, the raw COSE bytes (or their base64url
  // string — the JSON-safe form), or the JWK plus its algorithm.
  if (isObject(credential.publicKey) && 'export' in credential.publicKey) {
    // Node's KeyObject exposes an `export` method — treat as ready.
    if (!isInteger(credential.algorithm)) {
      throw invalidArgument(
        'authentication.finish: credential.algorithm (a COSE algorithm id) is required with a `publicKey` KeyObject',
      );
    }
    assertKeyMatchesAlgorithm(credential.publicKey, credential.algorithm);
    return { publicKey: credential.publicKey, algorithm: credential.algorithm };
  }
  let cose = credential.publicKeyCose instanceof Map ? credential.publicKeyCose : undefined;
  if (cose === undefined && (credential.publicKeyBytes !== undefined || credential.publicKeyBase64Url !== undefined)) {
    cose = decodeStoredCose(credential);
  }
  if (cose !== undefined) {
    let imported;
    try {
      imported = importCoseKey(cose);
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.PUBLIC_KEY_UNSUPPORTED,
        `authentication.finish: stored credential public key is unusable (${/** @type {Error} */ (err).message})`,
      );
    }
    // The COSE key names its own algorithm; a stored one must agree.
    if (credential.algorithm !== undefined && credential.algorithm !== imported.algorithm) {
      throw new PasskeyError(
        ErrorCode.UNSUPPORTED_ALGORITHM,
        `authentication.finish: credential.algorithm (${credential.algorithm}) does not match the stored key (${imported.algorithm})`,
      );
    }
    return { publicKey: imported.publicKey, algorithm: imported.algorithm };
  }
  if (isObject(credential.publicKeyJwk)) {
    if (!isInteger(credential.algorithm)) {
      throw invalidArgument(
        'authentication.finish: credential.algorithm (a COSE algorithm id) is required with `publicKeyJwk`',
      );
    }
    let publicKey;
    try {
      publicKey = createPublicKey({ key: credential.publicKeyJwk, format: 'jwk' });
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.PUBLIC_KEY_UNSUPPORTED,
        `authentication.finish: stored credential JWK is unusable (${/** @type {Error} */ (err).message})`,
      );
    }
    assertKeyMatchesAlgorithm(publicKey, credential.algorithm);
    return { publicKey, algorithm: credential.algorithm };
  }
  throw invalidArgument(
    'authentication.finish: credential must expose one of `publicKeyBase64Url`, `publicKeyBytes`, `publicKeyJwk` (+ algorithm), `publicKeyCose` (COSE Map) or `publicKey` (Node KeyObject)',
  );
}

/**
 * Decode the stored COSE key bytes (`publicKeyBytes`, or the base64url string
 * `publicKeyBase64Url`) into the Map `importCoseKey` takes.
 *
 * @param {{ publicKeyBytes?: Uint8Array, publicKeyBase64Url?: string }} credential
 * @returns {Map<unknown, unknown>}
 */
function decodeStoredCose(credential) {
  let bytes = credential.publicKeyBytes;
  if (bytes === undefined) {
    try {
      bytes = new Uint8Array(base64url.decode(String(credential.publicKeyBase64Url)));
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.PUBLIC_KEY_UNSUPPORTED,
        `authentication.finish: credential.publicKeyBase64Url is not valid base64url (${/** @type {Error} */ (err).message})`,
      );
    }
  }
  let cose;
  try {
    cose = decodeCbor(bytes);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `authentication.finish: stored credential public key is not valid COSE (${/** @type {Error} */ (err).message})`,
    );
  }
  if (!(cose instanceof Map)) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      'authentication.finish: stored credential public key is not a COSE map',
    );
  }
  return cose;
}

/**
 * The assertion signature does not cover userHandle, so the client can put
 * anything there. It is only trustworthy once it matches the handle stored
 * with the credential.
 *
 * @param {Uint8Array | null} userHandle  from the assertion
 * @param {string | Uint8Array | undefined} storedHandle
 * @returns {boolean} whether there were two handles and they matched
 */
function matchUserHandle(userHandle, storedHandle) {
  if (!userHandle || storedHandle === undefined) {
    return false;
  }
  let expected;
  try {
    expected = isString(storedHandle) ? base64url.decode(storedHandle) : Buffer.from(storedHandle);
  } catch (err) {
    throw invalidArgument(
      `authentication.finish: credential.userHandle must be a base64url string or bytes (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }
  if (!Buffer.from(userHandle).equals(expected)) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      "authentication.finish: response.userHandle does not match the credential's userHandle",
    );
  }
  return true;
}

/**
 * Bind the assertion to the stored credential and that credential to the
 * user. Without these, an app that resolves "the credential" one way and "the
 * user" another (challenge user, userHandle) accepts an attacker's own passkey
 * as the victim's login.
 *
 * @param {any} credential  the stored record
 * @param {unknown} presentedId  the assertion's credential id
 * @param {string | undefined} expectedUserId
 */
function assertStoredCredential(credential, presentedId, expectedUserId) {
  if (!isObject(credential) || typeof credential.counter !== 'number') {
    throw invalidArgument('authentication.finish: credential must include the stored counter (number)');
  }
  if (!isString(credential.id)) {
    throw invalidArgument('authentication.finish: credential.id (base64url, as returned by registration) is required');
  }
  if (presentedId !== credential.id) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      'authentication.finish: the assertion was made with a different credential than the one supplied',
    );
  }
  if (expectedUserId !== undefined) {
    if (!isString(credential.userId)) {
      throw invalidArgument(
        'authentication.finish: credential.userId (the owner) is required when expectedUserId is set',
      );
    }
    if (credential.userId !== expectedUserId) {
      throw new PasskeyError(
        ErrorCode.CREDENTIAL_MISMATCH,
        'authentication.finish: the credential does not belong to expectedUserId',
      );
    }
  }
}

/**
 * Look the credential up for a discoverable login. Without `expectedUserId`
 * nothing has named the user yet, so WebAuthn L3 §7.2 step 6 requires the
 * assertion's userHandle to be present and to match the stored one.
 *
 * @param {(credentialId: string, userHandle: string | undefined) => unknown} resolveCredential
 * @param {string} presentedId
 * @param {Uint8Array | null} userHandle
 * @param {string | undefined} expectedUserId
 * @returns {Promise<any>}
 */
async function lookUpCredential(resolveCredential, presentedId, userHandle, expectedUserId) {
  if (expectedUserId === undefined && userHandle === null) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      'authentication.finish: the assertion carries no userHandle to identify the user — pass expectedUserId',
    );
  }
  const credential = /** @type {any} */ (
    await resolveCredential(presentedId, userHandle === null ? undefined : base64url.encode(userHandle))
  );
  if (credential === null || credential === undefined) {
    throw new PasskeyError(ErrorCode.CREDENTIAL_MISMATCH, 'authentication.finish: unknown credential');
  }
  assertStoredCredential(credential, presentedId, expectedUserId);
  if (expectedUserId === undefined && credential.userHandle === undefined) {
    throw invalidArgument('authentication.finish: resolveCredential must return the stored userHandle');
  }
  return credential;
}

/**
 * @param {object} params
 * @param {object} params.response
 * @param {string} params.challengeToken
 * @param {string | string[]} params.expectedRpId
 * @param {string | string[] | RegExp} params.expectedOrigin
 * @param {string | Buffer} params.challengeSecret
 * @param {import('@exortek/challenge').IncrStore} params.challengeStore
 * @param {{
 *   id: string,
 *   userId?: string,
 *   userHandle?: string | Uint8Array,
 *   publicKeyBase64Url?: string,
 *   publicKeyBytes?: Uint8Array,
 *   publicKeyJwk?: import('node:crypto').JsonWebKey,
 *   publicKey?: import('node:crypto').KeyObject,
 *   publicKeyCose?: Map<unknown, unknown>,
 *   algorithm?: number,
 *   counter: number,
 *   transports?: string[],
 * }} [params.credential]
 *   The stored credential the assertion claims to be. `id` (base64url, as
 *   returned by registration) is required and must equal the assertion's
 *   credential id. `userId` — your user id for the owner — is required
 *   with `expectedUserId`; `userHandle` (the WebAuthn user.id, returned by
 *   registration.finish) is compared with the assertion's userHandle when
 *   both are present.
 * @param {(credentialId: string, userHandle: string | undefined) => unknown} [params.resolveCredential]
 *   Instead of `credential`, for discoverable (usernameless) logins: return
 *   the stored record for `credentialId`, or `null`. The record is held to the
 *   same checks as `credential`; without `expectedUserId` the assertion's
 *   userHandle must also be present and match its `userHandle`. The record is
 *   returned as `result.credential`.
 * @param {string} [params.expectedUserId]  the user this ceremony is for; the credential must belong to them
 * @param {boolean} [params.requireUserVerification=true]
 * @param {boolean} [params.requireBackupEligible=false]
 * @param {boolean} [params.requireBackedUp=false]
 * @param {boolean} [params.allowCrossOriginCeremony=false]
 * @param {string | string[]} [params.expectedTopOrigin]
 *   Pages allowed to embed your RP. Required when a cross-origin ceremony
 *   is accepted; the response's `topOrigin` must equal one of them.
 * @param {boolean} [params.allowAnyTopOrigin=false]
 *   Skip the `expectedTopOrigin` check (any page may embed your RP).
 *   Opt in to accepting `clientDataJSON.crossOrigin === true`. Off by
 *   default, matching registration.finish — the assertion is normally
 *   invoked from the top-level RP origin.
 * @param {boolean} [params.returnUnverifiedUserHandle=false]
 *   The assertion's userHandle is not signed. By default it is returned
 *   only when it matches `credential.userHandle`; set this to get the raw
 *   client-supplied value back (`userHandleVerified` stays false).
 * @param {'throw' | 'report'} [params.onCounterRollback='throw']
 *   What a signature counter that did not increase does (WebAuthn L3 §7.2
 *   leaves it to the RP). `'throw'` raises `COUNTER_ROLLBACK`. `'report'`
 *   accepts the assertion with `cloneWarning: true`, so you can apply your
 *   own risk policy; `newCounter` then stays at the stored value.
 * @param {string} [params.challengePrefix]
 * @returns {Promise<{
 *   verified: true,
 *   newCounter: number,
 *   cloneWarning: boolean,
 *   credentialId: string,
 *   userHandle: Uint8Array | null,
 *   userHandleVerified: boolean,
 *   deviceType: 'singleDevice' | 'multiDevice',
 *   backedUp: boolean,
 *   extensionResults: { client: object, authenticator: object },
 *   clientData: { origin: string, crossOrigin: boolean, topOrigin: string | undefined },
 *   rpId: string,
 *   credential?: any,
 * }>}
 */
export async function finish(params) {
  if (!isObject(params)) {
    throw invalidArgument('authentication.finish: options object required');
  }
  const {
    response,
    challengeToken,
    expectedRpId,
    expectedOrigin,
    challengeSecret,
    challengeStore,
    credential,
    resolveCredential,
    expectedUserId,
    requireUserVerification = true,
    requireBackupEligible = false,
    requireBackedUp = false,
    allowCrossOriginCeremony = false,
    expectedTopOrigin,
    allowAnyTopOrigin = false,
    returnUnverifiedUserHandle = false,
    onCounterRollback = 'throw',
    challengePrefix,
  } = params;

  assertCredentialEnvelope(response, CALLER);
  assertCeremonyConfig({ challengeToken, expectedRpId, expectedOrigin }, CALLER);
  if (onCounterRollback !== 'throw' && onCounterRollback !== 'report') {
    throw invalidArgument(`${CALLER}: onCounterRollback must be 'throw' or 'report'`);
  }
  if (resolveCredential !== undefined && (typeof resolveCredential !== 'function' || credential !== undefined)) {
    throw invalidArgument(`${CALLER}: pass either credential or resolveCredential (a function), not both`);
  }
  const envelope = /** @type {AssertionResponse} */ (response);
  const presentedId = isString(envelope.rawId) ? envelope.rawId : envelope.id;
  if (resolveCredential === undefined) {
    assertStoredCredential(credential, presentedId, expectedUserId);
  } else if (!isString(presentedId)) {
    throw invalidArgument(`${CALLER}: response.id is required`);
  }

  const clientDataJSON = decodeB64uField(envelope.response.clientDataJSON, 'clientDataJSON', CALLER);
  const authDataBytes = decodeB64uField(envelope.response.authenticatorData, 'authenticatorData', CALLER);
  const signature = decodeB64uField(envelope.response.signature, 'signature', CALLER);
  const userHandle = envelope.response.userHandle
    ? decodeB64uField(envelope.response.userHandle, 'userHandle', CALLER)
    : null;
  let userHandleVerified =
    resolveCredential === undefined &&
    matchUserHandle(userHandle, /** @type {StoredCredential} */ (credential).userHandle);
  const clientData = verifyClientData(
    {
      clientDataJSON,
      expectedType: 'webauthn.get',
      expectedOrigin,
      allowCrossOriginCeremony,
      expectedTopOrigin,
      allowAnyTopOrigin,
    },
    CALLER,
  );

  const stored =
    resolveCredential === undefined
      ? credential
      : await lookUpCredential(resolveCredential, /** @type {string} */ (presentedId), userHandle, expectedUserId);
  if (resolveCredential !== undefined) {
    userHandleVerified = matchUserHandle(userHandle, stored.userHandle);
  }

  await consumePasskeyChallenge({
    challengeToken,
    challengeBase64UrlFromClient: clientData.challengeBase64Url,
    secret: challengeSecret,
    store: challengeStore,
    step: 'authenticate',
    userId: expectedUserId,
    prefix: challengePrefix,
  });

  const authData = parseAuthData(authDataBytes);

  const rpId = verifyRpAndFlags(
    authData,
    expectedRpId,
    { requireUserVerification, requireBackupEligible, requireBackedUp },
    CALLER,
  );

  // Signed input: authData || SHA-256(clientDataJSON)  — WebAuthn L3 §7.2 step 20.
  const signedInput = concat(authDataBytes, sha256(clientDataJSON));

  const { publicKey, algorithm } = importCredentialKey(stored);
  const algParams = algorithmForId(algorithm);

  if (!verifyCoseSignature(publicKey, algParams, signedInput, signature)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'authentication.finish: signature does not verify against stored credential public key',
    );
  }

  // Counter monotonicity (WebAuthn L3 §7.2 step 21). Some
  // authenticators keep counter at 0 forever — that's allowed only
  // when the STORED counter is also 0; anything else must strictly
  // increase.
  const cloneWarning = !(authData.signCount === 0 && stored.counter === 0) && authData.signCount <= stored.counter;
  if (cloneWarning && onCounterRollback === 'throw') {
    throw new PasskeyError(
      ErrorCode.COUNTER_ROLLBACK,
      `authentication.finish: counter did not increase (stored=${stored.counter}, received=${authData.signCount}) — possible cloned authenticator`,
    );
  }

  return {
    verified: true,
    // A reported rollback must not lower the stored counter.
    newCounter: cloneWarning ? stored.counter : authData.signCount,
    cloneWarning,
    credentialId: /** @type {string} */ (envelope.id ?? envelope.rawId),
    userHandle: userHandleVerified || returnUnverifiedUserHandle ? userHandle : null,
    userHandleVerified,
    ...ceremonyResult({ authData, clientData, clientExtensionResults: envelope.clientExtensionResults, rpId }),
    ...(resolveCredential === undefined ? {} : { credential: stored }),
  };
}
