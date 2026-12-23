/**
 * The stored credential record in `authentication.finish`: bind the assertion
 * to it and to the user, and turn whichever key form it holds into a KeyObject.
 */

import { createPublicKey } from 'node:crypto';
import * as base64url from '../internal/base64url.js';
import { importCoseKey, assertKeyMatchesAlgorithm } from '../cose/key.js';
import { decode as decodeCbor } from '../cbor/decode.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import { invalidArgument } from '../internal/guards.js';
import { isString, isObject, isInteger, isBytes, isBoolean } from '@exortek/shared/predicates';

/**
 * The stored record the RP hands back, in any of the key forms it may have kept.
 *
 * @typedef {object} StoredCredential
 * @property {string} id
 * @property {string} [userId]
 * @property {string | Uint8Array} [userHandle]
 * @property {string} [publicKeyBase64Url]
 * @property {Uint8Array} [publicKeyBytes]
 * @property {import('node:crypto').webcrypto.JsonWebKey} [publicKeyJwk]
 * @property {import('node:crypto').KeyObject} [publicKey]
 * @property {Map<unknown, unknown>} [publicKeyCose]
 * @property {number} [algorithm]
 * @property {number} counter
 * @property {boolean} [backupEligible]  BE at registration; an assertion that differs is refused
 */

// Imported keys by their stored base64url string, so repeated logins with the
// same row skip the base64url and CBOR decode and createPublicKey. Bounded,
// least recently used first out; only strings of a stored key's usual size
// are kept, so an oversized row never pins memory.
const KEY_CACHE_MAX_ENTRIES = 1000;
const KEY_CACHE_MAX_LENGTH = 4096;
/** @type {Map<string, { publicKey: import('node:crypto').KeyObject, algorithm: number }>} */
const keyCache = new Map();

/** @param {any} credential  the stored record */
export function importCredentialKey(credential) {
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
  const cacheKey =
    cose === undefined &&
    credential.publicKeyBytes === undefined &&
    isString(credential.publicKeyBase64Url) &&
    credential.publicKeyBase64Url.length <= KEY_CACHE_MAX_LENGTH
      ? credential.publicKeyBase64Url
      : undefined;
  let imported = cacheKey === undefined ? undefined : keyCache.get(cacheKey);
  if (imported !== undefined) {
    // Move to the newest position.
    keyCache.delete(/** @type {string} */ (cacheKey));
    keyCache.set(/** @type {string} */ (cacheKey), imported);
  } else if (
    cose === undefined &&
    (credential.publicKeyBytes !== undefined || credential.publicKeyBase64Url !== undefined)
  ) {
    cose = decodeStoredCose(credential);
  }
  if (imported === undefined && cose !== undefined) {
    let fresh;
    try {
      fresh = importCoseKey(cose);
    } catch (err) {
      throw new PasskeyError(
        ErrorCode.PUBLIC_KEY_UNSUPPORTED,
        `authentication.finish: stored credential public key is unusable (${/** @type {Error} */ (err).message})`,
      );
    }
    imported = { publicKey: fresh.publicKey, algorithm: fresh.algorithm };
    if (cacheKey !== undefined) {
      keyCache.set(cacheKey, imported);
      if (keyCache.size > KEY_CACHE_MAX_ENTRIES) {
        keyCache.delete(/** @type {string} */ (keyCache.keys().next().value));
      }
    }
  }
  if (imported !== undefined) {
    // The COSE key names its own algorithm; a stored one must agree, also on a cached key.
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
export function matchUserHandle(userHandle, storedHandle) {
  if (!userHandle || storedHandle === undefined) {
    return false;
  }
  if (!Buffer.from(userHandle).equals(/** @type {Buffer} */ (decodeStoredHandle(storedHandle)))) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      "authentication.finish: response.userHandle does not match the credential's userHandle",
    );
  }
  return true;
}

/**
 * @param {unknown} storedHandle  `credential.userHandle`
 * @returns {Buffer | undefined}
 */
function decodeStoredHandle(storedHandle) {
  if (storedHandle === undefined) {
    return undefined;
  }
  if (isBytes(storedHandle)) {
    return Buffer.from(storedHandle);
  }
  try {
    if (!isString(storedHandle)) {
      throw new TypeError(`got ${typeof storedHandle}`);
    }
    return base64url.decode(storedHandle);
  } catch (err) {
    throw invalidArgument(
      `authentication.finish: credential.userHandle must be a base64url string or bytes (${/** @type {Error} */ (err).message})`,
      { cause: err },
    );
  }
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
export function assertStoredCredential(credential, presentedId, expectedUserId) {
  if (!isObject(credential)) {
    throw invalidArgument('authentication.finish: credential must be the stored credential record');
  }
  // The signature counter is a uint32 (WebAuthn L3 §6.1). NaN would compare
  // false against every received counter and hide a cloned authenticator.
  if (!isInteger(credential.counter) || credential.counter < 0 || credential.counter > 0xffffffff) {
    throw invalidArgument('authentication.finish: credential.counter must be an integer from 0 to 4294967295');
  }
  if (!isString(credential.id)) {
    throw invalidArgument('authentication.finish: credential.id (base64url, as returned by registration) is required');
  }
  // Its shape is checked here; its value is compared with the assertion's
  // only after the signature verified (see matchUserHandle).
  decodeStoredHandle(credential.userHandle);
  if (credential.backupEligible !== undefined && !isBoolean(credential.backupEligible)) {
    throw invalidArgument('authentication.finish: credential.backupEligible must be a boolean when present');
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
export async function lookUpCredential(resolveCredential, presentedId, userHandle, expectedUserId) {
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
