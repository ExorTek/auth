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

import { parseAuthData } from '../webauthn/auth-data.js';
import { algorithmForId, verifyCoseSignature } from '../cose/key.js';
import { consumePasskeyChallenge, precheckPasskeyChallenge } from '../internal/challenge.js';
import { concat } from '../internal/bytes.js';
import { PasskeyError, ErrorCode } from '../errors.js';
import {
  assertCeremonyConfig,
  assertCredentialEnvelope,
  ceremonyResult,
  decodeB64uField,
  FIELD_LIMITS,
  sha256,
  verifyClientData,
  verifyRpAndFlags,
  assertKnownOptions,
} from '../internal/ceremony.js';
import { invalidArgument } from '../internal/guards.js';
import { assertStoredCredential, importCredentialKey, lookUpCredential, matchUserHandle } from './stored-credential.js';
import { isString, isObject } from '@exortek/shared/predicates';

/** @typedef {import('./stored-credential.js').StoredCredential} StoredCredential */

const CALLER = 'authentication.finish';

/**
 * The fields of the `PublicKeyCredential` JSON this flow reads.
 *
 * @typedef {object} AssertionResponse
 * @property {string} [id]
 * @property {string} [rawId]
 * @property {Record<string, unknown>} response
 * @property {unknown} [clientExtensionResults]
 * @property {unknown} [authenticatorAttachment]
 */

/**
 * Check how the caller names the stored credential: a record or a resolver,
 * not both. A record is bound to the assertion right away.
 *
 * @param {object} params
 * @param {AssertionResponse} params.envelope
 * @param {unknown} params.credential
 * @param {unknown} params.resolveCredential
 * @param {string | undefined} params.expectedUserId
 * @returns {unknown} the credential id the assertion presents
 */
function assertCredentialSource({ envelope, credential, resolveCredential, expectedUserId }) {
  if (resolveCredential !== undefined && (typeof resolveCredential !== 'function' || credential !== undefined)) {
    throw invalidArgument(`${CALLER}: pass either credential or resolveCredential (a function), not both`);
  }
  const presentedId = isString(envelope.rawId) ? envelope.rawId : envelope.id;
  if (resolveCredential === undefined) {
    assertStoredCredential(credential, presentedId, expectedUserId);
  } else if (!isString(presentedId)) {
    throw invalidArgument(`${CALLER}: response.id is required`);
  }
  return presentedId;
}

/**
 * @param {any} stored  the stored credential record
 * @param {string} challengeUserId  the user the challenge was issued for
 */
function assertCredentialOwner(stored, challengeUserId) {
  if (!isString(stored.userId)) {
    throw invalidArgument(
      `${CALLER}: credential.userId (the owner) is required when the challenge was issued for a user (begin({ userId }))`,
    );
  }
  if (stored.userId !== challengeUserId) {
    throw new PasskeyError(
      ErrorCode.CREDENTIAL_MISMATCH,
      `${CALLER}: the credential does not belong to the user the challenge was issued for`,
    );
  }
}

/** @param {Record<string, unknown>} fields  `response.response` */
function decodeResponseFields(fields) {
  return {
    clientDataJSON: decodeB64uField(fields.clientDataJSON, 'clientDataJSON', CALLER, FIELD_LIMITS.clientDataJSON),
    authDataBytes: decodeB64uField(
      fields.authenticatorData,
      'authenticatorData',
      CALLER,
      FIELD_LIMITS.authenticatorData,
    ),
    signature: decodeB64uField(fields.signature, 'signature', CALLER, FIELD_LIMITS.signature),
    userHandle: fields.userHandle
      ? decodeB64uField(fields.userHandle, 'userHandle', CALLER, FIELD_LIMITS.userHandle)
      : null,
  };
}

/**
 * Signed input: authData || SHA-256(clientDataJSON)  — WebAuthn L3 §7.2 step 20.
 *
 * @param {any} stored  the stored credential record
 * @param {{ authDataBytes: Uint8Array, clientDataJSON: Uint8Array, signature: Uint8Array }} assertion
 */
function verifyAssertionSignature(stored, { authDataBytes, clientDataJSON, signature }) {
  const signedInput = concat(authDataBytes, sha256(clientDataJSON));

  const { publicKey, algorithm } = importCredentialKey(stored);
  const algParams = algorithmForId(algorithm);

  if (!verifyCoseSignature(publicKey, algParams, signedInput, signature)) {
    throw new PasskeyError(
      ErrorCode.SIGNATURE_INVALID,
      'authentication.finish: signature does not verify against stored credential public key',
    );
  }
}

/**
 * Backup eligibility is fixed when the credential is created (WebAuthn L3
 * §6.1.3, §7.2): an assertion that disagrees with the stored value does not
 * come from that credential's authenticator. Records stored without it
 * (older rows) are not compared.
 *
 * @param {boolean | undefined} storedBe  `credential.backupEligible`
 * @param {boolean} be  the assertion's BE flag
 */
function assertBackupEligibility(storedBe, be) {
  if (storedBe !== undefined && storedBe !== be) {
    throw new PasskeyError(
      ErrorCode.AUTH_DATA_INVALID,
      `authentication.finish: backup eligibility changed (stored ${storedBe}, assertion ${be})`,
    );
  }
}

/**
 * Counter monotonicity (WebAuthn L3 §7.2 step 21). Some authenticators keep
 * counter at 0 forever — that's allowed only when the STORED counter is also 0;
 * anything else must strictly increase.
 *
 * @param {number} received
 * @param {number} stored
 * @param {'throw' | 'report'} onCounterRollback
 * @returns {boolean} the counter did not increase and the caller asked to be told
 */
function checkCounter(received, stored, onCounterRollback) {
  const cloneWarning = !(received === 0 && stored === 0) && received <= stored;
  if (cloneWarning && onCounterRollback === 'throw') {
    throw new PasskeyError(
      ErrorCode.COUNTER_ROLLBACK,
      `authentication.finish: counter did not increase (stored=${stored}, received=${received}) — possible cloned authenticator`,
    );
  }
  return cloneWarning;
}

const KNOWN_OPTIONS = new Set([
  'response',
  'challengeToken',
  'expectedRpId',
  'expectedOrigin',
  'challengeSecret',
  'challengeStore',
  'credential',
  'resolveCredential',
  'expectedUserId',
  'requireUserVerification',
  'requireBackupEligible',
  'requireBackedUp',
  'allowCrossOriginCeremony',
  'expectedTopOrigin',
  'allowAnyTopOrigin',
  'returnUnverifiedUserHandle',
  'onCounterRollback',
  'challengePrefix',
]);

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
 *   publicKeyJwk?: import('node:crypto').webcrypto.JsonWebKey,
 *   publicKey?: import('node:crypto').KeyObject,
 *   publicKeyCose?: Map<unknown, unknown>,
 *   algorithm?: number,
 *   counter: number,
 *   backupEligible?: boolean,
 *   transports?: string[],
 * }} [params.credential]
 *   The stored credential the assertion claims to be. `id` (base64url, as
 *   returned by registration) is required and must equal the assertion's
 *   credential id. `userId` — your user id for the owner — is required
 *   with `expectedUserId` and when the challenge names a user; `userHandle` (the WebAuthn user.id, returned by
 *   registration.finish) is compared with the assertion's userHandle when
 *   both are present. `backupEligible` (stored by `serializeCredential`) must
 *   equal the assertion's BE flag when present.
 * @param {(credentialId: string, userHandle: string | undefined) => unknown} [params.resolveCredential]
 *   Instead of `credential`, for discoverable (usernameless) logins: return
 *   the stored record for `credentialId`, or `null`. The record is held to the
 *   same checks as `credential`; without `expectedUserId` the assertion's
 *   userHandle must also be present and match its `userHandle`. The record is
 *   returned as `result.credential`.
 * @param {string} [params.expectedUserId]  the user this ceremony is for; the credential must belong to them.
 *   When the challenge was issued with `begin({ userId })`, that user applies without it: the credential's
 *   `userId` must then equal it.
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
 *   userId: string | undefined,
 *   userPresent: boolean,
 *   userVerified: boolean,
 *   authenticatorAttachment: 'platform' | 'cross-platform' | undefined,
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
  assertKnownOptions(params, KNOWN_OPTIONS, CALLER);

  assertCredentialEnvelope(response, CALLER);
  assertCeremonyConfig(params, CALLER, ['returnUnverifiedUserHandle']);
  if (onCounterRollback !== 'throw' && onCounterRollback !== 'report') {
    throw invalidArgument(`${CALLER}: onCounterRollback must be 'throw' or 'report'`);
  }
  const envelope = /** @type {AssertionResponse} */ (response);
  const presentedId = assertCredentialSource({ envelope, credential, resolveCredential, expectedUserId });

  const assertion = decodeResponseFields(envelope.response);
  const { clientDataJSON, authDataBytes, userHandle } = assertion;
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

  // The resolver is application code (usually a database lookup): call it
  // only for a challenge token that is genuine, unexpired and for this
  // ceremony. The token is consumed below, once the record is known.
  if (resolveCredential !== undefined) {
    await precheckPasskeyChallenge({
      challengeToken,
      secret: challengeSecret,
      step: 'authenticate',
      userId: expectedUserId,
      prefix: challengePrefix,
    });
  }
  const stored =
    resolveCredential === undefined
      ? credential
      : await lookUpCredential(resolveCredential, /** @type {string} */ (presentedId), userHandle, expectedUserId);

  const { userId: challengeUserId } = await consumePasskeyChallenge({
    challengeToken,
    challengeBase64UrlFromClient: clientData.challengeBase64Url,
    secret: challengeSecret,
    store: challengeStore,
    step: 'authenticate',
    userId: expectedUserId,
    prefix: challengePrefix,
  });
  // begin({ userId }) bound the challenge to a user. expectedUserId was
  // already compared with it; without expectedUserId the credential must
  // still belong to that user, or a ceremony started for one user would
  // complete with anyone's passkey.
  if (expectedUserId === undefined && challengeUserId !== undefined) {
    assertCredentialOwner(stored, challengeUserId);
  }

  const authData = parseAuthData(authDataBytes);

  const rpId = verifyRpAndFlags(
    authData,
    expectedRpId,
    { requireUserVerification, requireBackupEligible, requireBackedUp },
    CALLER,
  );

  verifyAssertionSignature(stored, assertion);
  // The userHandle is compared only now: compared earlier, CREDENTIAL_MISMATCH
  // versus SIGNATURE_INVALID would tell a caller without the private key
  // whether a guessed handle (the app's user id) owns a credential id.
  const userHandleVerified = matchUserHandle(userHandle, /** @type {StoredCredential} */ (stored).userHandle);
  assertBackupEligibility(stored.backupEligible, authData.flags.be);
  const cloneWarning = checkCounter(authData.signCount, stored.counter, onCounterRollback);

  return {
    verified: true,
    // A reported rollback must not lower the stored counter.
    newCounter: cloneWarning ? stored.counter : authData.signCount,
    cloneWarning,
    // The stored record's id, not the client's: the two are equal by now,
    // and only the stored one is known to be a well-formed string.
    credentialId: /** @type {string} */ (stored.id),
    userHandle: userHandleVerified || returnUnverifiedUserHandle ? userHandle : null,
    userHandleVerified,
    userId: expectedUserId ?? challengeUserId,
    ...ceremonyResult({
      authData,
      clientData,
      clientExtensionResults: envelope.clientExtensionResults,
      authenticatorAttachment: envelope.authenticatorAttachment,
      rpId,
    }),
    ...(resolveCredential === undefined ? {} : { credential: stored }),
  };
}
