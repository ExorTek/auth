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

import { createHash, createPublicKey } from 'node:crypto';
import * as base64url from '../internal/base64url.js';
import { parseAuthData } from '../webauthn/auth-data.js';
import { parseClientData } from '../webauthn/client-data.js';
import { assertTopOrigin, matchesOrigin } from '../webauthn/origin-check.js';
import { matchRpId } from '../webauthn/rp-id-match.js';
import { enforceFlags, deviceTypeFromFlags } from '../webauthn/flags.js';
import { readClientExtensionResults, readAuthenticatorExtensions } from '../webauthn/extensions.js';
import { importCoseKey, algorithmForId, assertKeyMatchesAlgorithm, verifyCoseSignature } from '../cose/key.js';
import { decode as decodeCbor } from '../cbor/decode.js';
import { consumePasskeyChallenge } from '../internal/challenge.js';
import { concat } from '../internal/bytes.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { isString, isObject, isInteger } from '@exortek/shared/predicates';

function decodeB64uField(value, field) {
  if (!isString(value) || value.length === 0) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      `authentication.finish: response.${field} must be a base64url string`,
    );
  }
  try {
    return new Uint8Array(base64url.decode(value));
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      `authentication.finish: response.${field} is not valid base64url (${err.message})`,
    );
  }
}

function importCredentialKey(credential) {
  // The RP hands back whatever it stored at registration. Forms, in order:
  // a ready KeyObject, the COSE Map, the raw COSE bytes (or their base64url
  // string — the JSON-safe form), or the JWK plus its algorithm.
  if (isObject(credential.publicKey) && 'export' in credential.publicKey) {
    // Node's KeyObject exposes an `export` method — treat as ready.
    if (!isInteger(credential.algorithm)) {
      throw new PasskeyError(
        ErrorCode.INVALID_ARGUMENT,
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
        `authentication.finish: stored credential public key is unusable (${err.message})`,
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
      throw new PasskeyError(
        ErrorCode.INVALID_ARGUMENT,
        'authentication.finish: credential.algorithm (a COSE algorithm id) is required with `publicKeyJwk`',
      );
    }
    let publicKey;
    try {
      publicKey = createPublicKey({ key: credential.publicKeyJwk, format: 'jwk' });
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.PUBLIC_KEY_UNSUPPORTED,
        `authentication.finish: stored credential JWK is unusable (${err.message})`,
      );
    }
    assertKeyMatchesAlgorithm(publicKey, credential.algorithm);
    return { publicKey, algorithm: credential.algorithm };
  }
  throw new PasskeyError(
    ErrorCode.INVALID_ARGUMENT,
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
        `authentication.finish: credential.publicKeyBase64Url is not valid base64url (${err.message})`,
      );
    }
  }
  let cose;
  try {
    cose = decodeCbor(bytes);
  } catch (err) {
    throw new PasskeyError(
      ErrorCode.PUBLIC_KEY_UNSUPPORTED,
      `authentication.finish: stored credential public key is not valid COSE (${err.message})`,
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
 * }} params.credential
 *   The stored credential the assertion claims to be. `id` (base64url, as
 *   returned by registration) is required and must equal the assertion's
 *   credential id. `userId` — your user id for the owner — is required
 *   with `expectedUserId`; `userHandle` (the WebAuthn user.id, returned by
 *   registration.finish) is compared with the assertion's userHandle when
 *   both are present.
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
 * @param {string} [params.challengePrefix]
 * @returns {Promise<{
 *   verified: true,
 *   newCounter: number,
 *   credentialId: string,
 *   userHandle: Uint8Array | null,
 *   userHandleVerified: boolean,
 *   deviceType: 'singleDevice' | 'multiDevice',
 *   backedUp: boolean,
 *   extensionResults: { client: object, authenticator: object },
 *   clientData: { origin: string, crossOrigin: boolean, topOrigin: string | undefined },
 *   rpId: string,
 * }>}
 */
export async function finish(params) {
  if (!isObject(params)) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'authentication.finish: options object required');
  }
  const {
    response,
    challengeToken,
    expectedRpId,
    expectedOrigin,
    challengeSecret,
    challengeStore,
    credential,
    expectedUserId,
    requireUserVerification = true,
    requireBackupEligible = false,
    requireBackedUp = false,
    allowCrossOriginCeremony = false,
    expectedTopOrigin,
    allowAnyTopOrigin = false,
    returnUnverifiedUserHandle = false,
    challengePrefix,
  } = params;

  if (!isObject(response) || !response.response) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      'authentication.finish: response must be a WebAuthn PublicKeyCredential-shaped object',
    );
  }
  if (response.type !== undefined && response.type !== 'public-key') {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      `authentication.finish: response.type must be 'public-key' (got "${response.type}")`,
    );
  }
  // `id` is the base64url of `rawId`; reject a client that disagrees
  // with itself (matches SimpleWebAuthn). Only when both are present.
  if (isString(response.id) && isString(response.rawId) && response.id !== response.rawId) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      'authentication.finish: response.id must equal response.rawId (base64url mismatch)',
    );
  }
  if (!isString(challengeToken) || challengeToken.length === 0) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'authentication.finish: challengeToken is required');
  }
  if (!expectedRpId) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'authentication.finish: expectedRpId is required');
  }
  if (!expectedOrigin) {
    throw new PasskeyError(ErrorCode.INVALID_ARGUMENT, 'authentication.finish: expectedOrigin is required');
  }
  if (!isObject(credential) || typeof credential.counter !== 'number') {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      'authentication.finish: credential must include the stored counter (number)',
    );
  }
  if (!isString(credential.id)) {
    throw new PasskeyError(
      ErrorCode.INVALID_ARGUMENT,
      'authentication.finish: credential.id (base64url, as returned by registration) is required',
    );
  }
  // Bind the assertion to the stored credential and that credential to the
  // user. Without these, an app that resolves "the credential" one way and
  // "the user" another (challenge user, userHandle) accepts an attacker's
  // own passkey as the victim's login.
  const presentedId = isString(response.rawId) ? response.rawId : response.id;
  if (presentedId !== credential.id) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      'authentication.finish: the assertion was made with a different credential than the one supplied',
    );
  }
  if (expectedUserId !== undefined) {
    if (!isString(credential.userId)) {
      throw new PasskeyError(
        ErrorCode.INVALID_ARGUMENT,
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

  const clientDataJSON = decodeB64uField(response.response.clientDataJSON, 'response.clientDataJSON');
  const authDataBytes = decodeB64uField(response.response.authenticatorData, 'response.authenticatorData');
  const signature = decodeB64uField(response.response.signature, 'response.signature');
  const userHandle = response.response.userHandle
    ? decodeB64uField(response.response.userHandle, 'response.userHandle')
    : null;
  // The assertion signature does not cover userHandle, so the client can
  // put anything there. It is only trustworthy once it matches the handle
  // stored with the credential.
  let userHandleVerified = false;
  if (userHandle && credential.userHandle !== undefined) {
    let stored;
    try {
      stored = isString(credential.userHandle)
        ? base64url.decode(credential.userHandle)
        : Buffer.from(credential.userHandle);
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.INVALID_ARGUMENT,
        `authentication.finish: credential.userHandle must be a base64url string or bytes (${err.message})`,
        { cause: err },
      );
    }
    if (!Buffer.from(userHandle).equals(stored)) {
      throw new PasskeyError(
        ErrorCode.CREDENTIAL_MISMATCH,
        "authentication.finish: response.userHandle does not match the credential's userHandle",
      );
    }
    userHandleVerified = true;
  }

  let clientData;
  try {
    clientData = parseClientData(clientDataJSON);
  } catch (err) {
    throw new PasskeyError(ErrorCode.CLIENT_DATA_INVALID, `authentication.finish: ${err.message}`);
  }
  if (clientData.type !== 'webauthn.get') {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      `authentication.finish: clientData.type must be "webauthn.get" (got "${clientData.type}")`,
    );
  }
  if (!matchesOrigin(clientData.origin, expectedOrigin)) {
    throw new PasskeyError(
      ErrorCode.ORIGIN_MISMATCH,
      `authentication.finish: origin "${clientData.origin}" not in expectedOrigin`,
    );
  }
  if (clientData.crossOrigin && !allowCrossOriginCeremony) {
    throw new PasskeyError(
      ErrorCode.CLIENT_DATA_INVALID,
      'authentication.finish: clientDataJSON.crossOrigin=true — set allowCrossOriginCeremony to accept cross-origin ceremonies',
    );
  }
  assertTopOrigin(clientData, { expectedTopOrigin, allowAnyTopOrigin }, 'authentication.finish');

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

  const rpMatch = matchRpId(authData.rpIdHash, expectedRpId);
  if (!rpMatch) {
    throw new PasskeyError(
      ErrorCode.RP_ID_MISMATCH,
      'authentication.finish: rpIdHash does not match any expected RP ID',
    );
  }

  enforceFlags(authData.flags, { requireUserVerification, requireBackupEligible, requireBackedUp });

  // Signed input: authData || SHA-256(clientDataJSON)  — WebAuthn L3 §7.2 step 20.
  const clientDataHash = new Uint8Array(createHash('sha256').update(clientDataJSON).digest());
  const signedInput = concat(authDataBytes, clientDataHash);

  const { publicKey, algorithm } = importCredentialKey(credential);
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
  if (authData.signCount === 0 && credential.counter === 0) {
    // OK — permitted no-counter case.
  } else if (authData.signCount <= credential.counter) {
    throw new PasskeyError(
      ErrorCode.COUNTER_ROLLBACK,
      `authentication.finish: counter did not increase (stored=${credential.counter}, received=${authData.signCount}) — possible cloned authenticator`,
    );
  }

  return {
    verified: true,
    newCounter: authData.signCount,
    credentialId: response.id ?? response.rawId,
    userHandle: userHandleVerified || returnUnverifiedUserHandle ? userHandle : null,
    userHandleVerified,
    deviceType: deviceTypeFromFlags(authData.flags),
    backedUp: authData.flags.bs,
    extensionResults: {
      client: readClientExtensionResults(response.clientExtensionResults),
      authenticator: readAuthenticatorExtensions(authData.extensions),
    },
    clientData: { origin: clientData.origin, crossOrigin: clientData.crossOrigin, topOrigin: clientData.topOrigin },
    rpId: rpMatch.matched,
  };
}
